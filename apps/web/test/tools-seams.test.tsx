import { renderToString } from 'react-dom/server';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const cf = vi.hoisted(() => ({ env: {} as Record<string, string | undefined> }));
const account = vi.hoisted(() => ({ value: null as unknown }));
vi.mock('cloudflare:workers', () => cf);
vi.mock('../app/data/data.server', () => ({
  currentMode: () => 'fixtures',
  bridge: <T,>(run: () => Promise<T>) => run(),
  getAccount: async () => account.value,
}));

import { CHANGE_KINDS } from '@ti/core/changes';
import { toolApiPath } from '@ti/core/tools';
import { MAIN_LINKS, mainLinks, Shell } from '../app/components/shell';
import { StackButton } from '../app/components/stack-button';
import { createAccountClient, createSiteData } from '../app/data/api.server';
import { resetFixtureAccounts } from '../app/data/fixture-account.server';
import { fixtureApi } from '../app/data/fixture-api.server';
import { GuardError } from '../app/data/guards';
import {
  guardStackActivity,
  guardStackItem,
  guardStackList,
  guardTool,
  guardToolHit,
  guardToolSearch,
  guardToolThreat,
  guardVersionCheck,
} from '../app/data/tools-guards';
import { AuthProvider } from '../app/lib/auth';
import { loader as stackLoader } from '../app/routes/stack';
import { loader as toolsLoader } from '../app/routes/tools';
import { loader as packageLoader } from '../app/routes/tools-package';
import { loader as productLoader } from '../app/routes/tools-product';
import { fakeApi } from './fake-api';

const setEnv = (vars: Record<string, string | undefined>) => {
  for (const k of Object.keys(cf.env)) delete cf.env[k];
  Object.assign(cf.env, vars);
};
const req = (path: string) => ({ request: new Request(`https://ti-web.test${path}`) }) as never;
const statusOf = async (run: () => unknown): Promise<number> => {
  try {
    await run();
    return 200;
  } catch (e) {
    const r = e as { init?: { status?: number }; status?: number };
    return r.init?.status ?? r.status ?? -1;
  }
};

const ROUTES: [string, (a: never) => unknown, string][] = [
  ['/tools', toolsLoader, '/tools'],
  ['/tools/p/apache/log4j', productLoader, '/tools/p/apache/log4j'],
  ['/tools/pkg/npm/lodash', packageLoader, '/tools/pkg/npm/lodash'],
];

describe('stub routes', () => {
  beforeEach(() => {
    setEnv({});
    account.value = null;
  });
  it.each(ROUTES)(
    '%s answers 404 with the switch off and serves the stub with it on',
    async (path, loader) => {
      for (const v of [undefined, '0', 'true']) {
        setEnv({ TOOLS_ENABLED: v });
        expect(await statusOf(() => loader(req(path)))).toBe(404);
      }
      setEnv({ TOOLS_ENABLED: '1', SITE_ORIGIN: 'https://mti.test' });
      expect(await loader(req(path))).toEqual({ origin: 'https://mti.test' });
    },
  );
  it('stack: 404 off (even signed out), sign-in redirect signed out, no-store when signed in', async () => {
    setEnv({ TOOLS_ENABLED: '0' });
    expect(await statusOf(() => stackLoader(req('/stack')))).toBe(404);
    setEnv({ TOOLS_ENABLED: '1' });
    try {
      await stackLoader(req('/stack'));
      expect.unreachable();
    } catch (e) {
      const res = e as Response;
      expect(res.status).toBe(302);
      expect(res.headers.get('location')).toBe('/sign-in?redirect_url=%2Fstack');
    }
    account.value = { session: { userId: 'u' }, client: {} };
    const out = (await stackLoader(req('/stack'))) as { init?: { headers?: Record<string, string> } };
    expect(out.init?.headers?.['Cache-Control']).toBe('private, no-store');
  });
});

describe('the pages say "Coming soon"', async () => {
  const { default: Tools } = await import('../app/routes/tools');
  const { default: Stack } = await import('../app/routes/stack');
  it('renders the stub', () => {
    expect(renderToString(<Tools />)).toContain('Coming soon');
    expect(renderToString(<Stack />)).toContain('Coming soon');
  });
  it('StackButton renders nothing yet', () => {
    expect(renderToString(<StackButton toolId="apache/log4j" />)).toBe('');
  });
});

describe('navigation', () => {
  const html = (toolsEnabled: boolean, fakeUser: string | null = null) =>
    renderToString(
      <AuthProvider auth={{ kind: 'fake', fakeUser }} loaderData={{}}>
        <RouterProvider
          router={createMemoryRouter(
            [
              {
                path: '*',
                element: (
                  <Shell sample={false} sourceCount={55} toolsEnabled={toolsEnabled}>
                    <h1>Page</h1>
                  </Shell>
                ),
              },
            ],
            { initialEntries: ['/'] },
          )}
        />
      </AuthProvider>,
    );
  it('shows My Stack in the account area only when signed in and the switch is on', () => {
    expect(html(true, 'demo')).toContain('href="/stack"');
    expect(html(true, 'demo')).toContain('My Stack');
    expect(html(false, 'demo')).not.toContain('href="/stack"');
    expect(html(true, 'demo')).toContain('href="/account"');
    expect(html(true, null)).not.toContain('href="/stack"');
  });
  it('shows Software only with the switch on, right after Vulnerabilities', () => {
    expect(mainLinks(false).map((l) => l.label)).not.toContain('Software');
    const labels = mainLinks(true).map((l) => l.label);
    expect(labels[labels.indexOf('Vulnerabilities') + 1]).toBe('Software');
    expect(MAIN_LINKS.filter((l) => l.feature === 'tools')).toHaveLength(1);
    expect(html(false)).not.toContain('>Software</a>');
    expect(html(true)).toContain('href="/tools"');
    expect(html(true)).toContain('>Software</a>');
  });
});

describe('guards', () => {
  const site = createSiteData(
    { fetch: (i, init) => fixtureApi(new Request(i as RequestInfo, init)) },
    'fixtures',
    {
      requestId: 'req-test-0001',
      ip: null,
    },
  );
  beforeEach(resetFixtureAccounts);

  it('accept every fixture response', async () => {
    const search = await site.tools();
    expect(search.items).toHaveLength(5);
    expect(search.items.filter((t) => t.kind === 'product')).toHaveLength(3);
    expect(search.items.filter((t) => t.kind === 'package')).toHaveLength(2);
    for (const hit of search.items) {
      const page = await site.tool(hit.id);
      expect(page && 'tool' in page ? page.tool.id : null, hit.id).toBe(hit.id);
    }
    expect((await site.tools('log4j')).items.map((t) => t.id)).toEqual(['apache/log4j']);
    expect((await site.tools(undefined, 'package')).items).toHaveLength(2);
    expect(await site.tool('nope/none')).toBeNull();
    expect(await site.tool('Bad ID')).toBeNull();
    const check = await site.versionCheck({ tool: 'apache/log4j', version: '2.14.1' });
    expect(check).toMatchObject({ tool: 'apache/log4j', asked: '2.14.1', result: 'unknown' });
    expect(await site.versionCheck({ tool: 'nope/none', version: '1' })).toBeNull();

    const client = createAccountClient(
      { fetch: (i, init) => fixtureApi(new Request(i as RequestInfo, init)) },
      'fake.ada',
      { requestId: 'req-test-0002', ip: null },
    );
    const stack = await client.stackList();
    expect(stack.items).toHaveLength(2);
    expect((await client.stackActivity()).items).toHaveLength(3);
    const added = await client.stackAdd({ tool: 'langflow/langflow', version: '1.2.0', alertsOn: false });
    expect(added).toMatchObject({ version: '1.2.0', alertsOn: false });
    expect((await client.stackPatch(added.id, { alertsOn: true })).alertsOn).toBe(true);
    await client.stackRemove(added.id);
    expect((await client.stackList()).items).toHaveLength(2);
  });

  it('refuse a response with a missing or wrongly typed field', async () => {
    const hit = (await site.tools()).items[0] as unknown as Record<string, unknown>;
    expect(guardToolHit(hit)).toEqual(hit);
    for (const key of Object.keys(hit)) {
      const broken = { ...hit };
      delete broken[key];
      expect(() => guardToolHit(broken), `missing ${key}`).toThrow(GuardError);
    }
    expect(() => guardToolHit({ ...hit, counts: { fix_now: 1 } })).toThrow(GuardError);
    expect(() => guardToolHit({ ...hit, kind: 'other' })).toThrow(GuardError);
    expect(() => guardToolHit({ ...hit, name: 3 })).toThrow(GuardError);

    const page = (await site.tool('apache/log4j')) as unknown as Record<string, unknown>;
    expect(guardTool(page)).toEqual(page);
    for (const key of Object.keys(page)) {
      const broken = { ...page };
      delete broken[key];
      expect(() => guardTool(broken), `missing ${key}`).toThrow(GuardError);
    }
    const threat = (page.threats as Record<string, unknown>[])[0] as Record<string, unknown>;
    for (const key of Object.keys(threat)) {
      const broken = { ...threat };
      delete broken[key];
      expect(() => guardToolThreat(broken), `threat missing ${key}`).toThrow(GuardError);
    }
    expect(() => guardToolThreat({ ...threat, signals: ['mystery'] })).toThrow(GuardError);
    expect(() => guardToolThreat({ ...threat, priority: 'urgent' })).toThrow(GuardError);
    expect(() => guardToolSearch({ query: 'x', items: [] })).toThrow(GuardError);
    expect(() => guardVersionCheck({ tool: 't', asked: '1', result: 'maybe', hits: [], asOf: 'x' })).toThrow(
      GuardError,
    );
    expect(() => guardStackItem({ id: 'x' })).toThrow(GuardError);
    expect(() => guardStackList({ items: [] })).toThrow(GuardError);
    expect(() => guardStackActivity({ items: [{ id: 'x' }], next: null })).toThrow(GuardError);
    expect(() =>
      guardStackActivity({
        items: [
          {
            id: 'a',
            at: 't',
            kind: 'not_a_kind',
            tool: { id: 'a/b', name: 'n' },
            entity: { key: 'k', title: null, link: 'entry', url: null },
            versionCheck: 'any',
          },
        ],
        next: null,
      }),
    ).toThrow(GuardError);
    expect(CHANGE_KINDS).toContain('new_vuln');
  });
});

describe('the site client', () => {
  const ctx = { requestId: 'req-test-0003', ip: null };
  it('builds tool paths with toolApiPath, and a version goes in a POST body, never a URL', async () => {
    const f = fakeApi({
      '/v1/tools/pkg/npm/%40babel%2Fcore': { status: 404 },
      '/v1/tools/version-check': { status: 404 },
    });
    const site = createSiteData(f.api, 'api', ctx);
    expect(await site.tool('pkg:npm/%40babel%2Fcore')).toBeNull();
    expect(new URL((f.requests[0] as Request).url).pathname).toBe(toolApiPath('pkg:npm/%40babel%2Fcore'));
    expect(await site.versionCheck({ tool: 'apache/log4j', version: '2.14.1' })).toBeNull();
    const r = f.requests[1] as Request;
    expect(r.method).toBe('POST');
    expect(r.url).not.toContain('2.14.1');
    expect(await r.text()).toBe('{"tool":"apache/log4j","version":"2.14.1"}');
    expect(r.headers.get('content-type')).toBe('application/json');
    expect(r.headers.get('cookie')).toBeNull();
  });
  it('maps a 301 to the page path of the merged tool', async () => {
    const f = fakeApi({
      '/v1/tools/p/old/name': { status: 301, headers: { location: '/v1/tools/p/new/name' } },
      '/v1/tools/p/evil/name': { status: 301, headers: { location: 'https://evil.test/v1/tools/p/x/y' } },
    });
    const site = createSiteData(f.api, 'api', ctx);
    expect(await site.tool('old/name')).toEqual({ movedTo: '/tools/p/new/name' });
    await expect(site.tool('evil/name')).rejects.toThrow();
  });
  it("accepts a moved package path whose name keeps !'()* unescaped", async () => {
    const f = fakeApi({
      '/v1/tools/pkg/npm/a': { status: 301, headers: { location: "/v1/tools/pkg/npm/it's-(a)!*" } },
    });
    const site = createSiteData(f.api, 'api', ctx);
    expect(await site.tool('pkg:npm/a')).toEqual({ movedTo: "/tools/pkg/npm/it's-(a)!*" });
  });
  it('sends nothing without a valid ID', async () => {
    const f = fakeApi({});
    expect(await createSiteData(f.api, 'api', ctx).tool('../x')).toBeNull();
    expect(f.requests).toHaveLength(0);
  });
});
