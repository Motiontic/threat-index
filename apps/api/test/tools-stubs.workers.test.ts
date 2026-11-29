import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { MCP_HEADERS, type McpIdentity, signMcpAssertion } from '@ti/core/mcp-user';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/index';
import { findMcpRoute } from '../src/lib/mcp-routes';

const stubClerk = async (c: any, next: any) => {
  const user = c.req.header('x-test-user');
  c.set('clerkAuth', () => ({ userId: user ?? null }));
  await next();
};
const app = createApp(stubClerk);
const SECRET = 'mcp-test-secret';

const ROUTES: { method: string; path: string; stack: boolean; body?: unknown }[] = [
  { method: 'GET', path: '/v1/tools?q=log4j', stack: false },
  { method: 'GET', path: '/v1/tools/p/apache/log4j', stack: false },
  { method: 'GET', path: '/v1/tools/pkg/npm/lodash', stack: false },
  {
    method: 'POST',
    path: '/v1/tools/version-check',
    stack: false,
    body: { tool: 'apache/log4j', version: '1' },
  },
  { method: 'GET', path: '/v1/me/stack', stack: true },
  { method: 'PUT', path: '/v1/me/stack/items', stack: true, body: { tool: 'apache/log4j' } },
  { method: 'PATCH', path: '/v1/me/stack/items/abc', stack: true, body: { alertsOn: false } },
  { method: 'DELETE', path: '/v1/me/stack/items/abc', stack: true },
  { method: 'GET', path: '/v1/me/stack/activity', stack: true },
];

async function call(r: (typeof ROUTES)[number], e: object, user?: string) {
  const headers: Record<string, string> = {};
  if (user) headers['x-test-user'] = user;
  const init: RequestInit = { method: r.method, headers };
  if (r.body !== undefined) {
    init.body = JSON.stringify(r.body);
    headers['content-type'] = 'application/json';
  }
  const ctx = createExecutionContext();
  const res = await app.fetch(new Request(`https://api.test${r.path}`, init), e as never, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}
const on = { ...env, TOOLS_ENABLED: '1' };
const off = { ...env, TOOLS_ENABLED: '0' };

describe('software registry and My Stack stubs', () => {
  it.each(ROUTES)('$method $path: 404 with the switch off, even signed in', async (r) => {
    for (const user of [undefined, 'u1']) {
      const res = await call(r, off, user);
      expect(res.status).toBe(404);
      const body = (await res.json()) as { error: string; requestId?: string };
      expect(body.error).toBe('not_found');
      expect(typeof body.requestId).toBe('string');
    }
    const unset = await call(r, { ...env, TOOLS_ENABLED: undefined });
    expect(unset.status).toBe(404);
  });
  it.each(ROUTES)('$method $path: with the switch off the 404 equals an unknown path 404', async (r) => {
    // Same body and headers, ignoring the request ID's value.
    const shape = async (res: Response) => {
      const body = (await res.json()) as Record<string, unknown>;
      const headers = [...res.headers.entries()].map(([k, v]) => [k, /request-?id/i.test(k) ? '<id>' : v]);
      return {
        status: res.status,
        body: { ...body, requestId: body.requestId ? '<id>' : undefined },
        headers,
      };
    };
    const unknown = await call(
      { method: r.method, path: '/v1/no-such-route', stack: false, body: r.body },
      off,
    );
    const offRoute = await call(r, off);
    expect(await shape(offRoute)).toEqual(await shape(unknown));
  });
  it.each(ROUTES)('$method $path: 401 signed out (stack) or 501 with the switch on', async (r) => {
    const res = await call(r, on);
    if (r.stack) {
      expect([res.status, await res.json()]).toEqual([401, { error: 'sign_in_required' }]);
    } else {
      expect([res.status, await res.json()]).toEqual([501, { error: 'not_implemented' }]);
    }
    const signed = await call(r, on, 'u1');
    expect([signed.status, await signed.json()]).toEqual([501, { error: 'not_implemented' }]);
    if (r.stack) expect(signed.headers.get('cache-control')).toContain('no-store');
  });
  it('MCP_ROUTES lists every new route with the right scope', () => {
    for (const r of ROUTES) {
      const path = r.path.split('?')[0] as string;
      const hit = findMcpRoute(r.method, path);
      expect(hit, `${r.method} ${path}`).not.toBeNull();
      expect(hit?.scope, `${r.method} ${path}`).toBe(
        ['PUT', 'PATCH', 'DELETE'].includes(r.method) && r.stack ? 'mti:watch' : 'mti:read',
      );
    }
  });
  it('a signed MCP call with mti:read alone on a stack write gets 403 insufficient_scope', async () => {
    const id: McpIdentity = {
      sub: 'user_abcdefghij1',
      scopes: ['mti:read'],
      clientId: 'https://client.example/mcp',
    };
    for (const r of ROUTES.filter((x) => ['PUT', 'PATCH', 'DELETE'].includes(x.method) && x.stack)) {
      const requestId = crypto.randomUUID();
      const body =
        r.body === undefined
          ? null
          : (new TextEncoder().encode(JSON.stringify(r.body)).buffer as ArrayBuffer);
      const signed = await signMcpAssertion(
        SECRET,
        id,
        { requestId, method: r.method, pathWithQuery: r.path, body },
        Math.floor(Date.now() / 1000),
      );
      const init: RequestInit = { method: r.method, headers: { 'x-request-id': requestId, ...signed } };
      if (r.body !== undefined) init.body = JSON.stringify(r.body);
      const ctx = createExecutionContext();
      const res = await app.fetch(
        new Request(`https://ti-api.internal${r.path}`, init),
        { ...on, MCP_HMAC_SECRET: SECRET } as never,
        ctx,
      );
      await waitOnExecutionContext(ctx);
      expect([res.status, ((await res.json()) as any).error], r.path).toEqual([403, 'insufficient_scope']);
    }
    expect(MCP_HEADERS).toBeDefined();
  });
});
