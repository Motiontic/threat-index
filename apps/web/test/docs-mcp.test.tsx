import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { renderToString } from 'react-dom/server';
import { StaticRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const cf = vi.hoisted(() => ({ env: {} as Record<string, string | undefined> }));
vi.mock('cloudflare:workers', () => cf);

import { McpDocsPage } from '../app/components/mcp-docs-page';
import { Footer } from '../app/components/shell';
import { AGENT_RULE, addCommand, MCP_TOOLS } from '../app/lib/mcp-docs';
import { loader } from '../app/routes/docs-mcp';

const MCP_TOOLS_DIR = resolve(__dirname, '..', '..', 'mcp', 'src', 'tools');

const render = (origin: string) =>
  renderToString(
    <StaticRouter location="/docs/mcp">
      <McpDocsPage origin={origin} />
    </StaticRouter>,
  ).replace(/ data-discover="true"/g, '');

/** The tool names apps/mcp switches on, in its order. */
function enabledMcpTools(): string[] {
  const index = readFileSync(resolve(MCP_TOOLS_DIR, 'index.ts'), 'utf8');
  const order = /TOOL_ORDER = \[([\s\S]*?)\] as const/.exec(index)?.[1] ?? '';
  const names = [...order.matchAll(/'(mti_[a-z_]+)'/g)].map((m) => m[1] as string);
  return names.filter((n) =>
    /\benabled: true\b/.test(readFileSync(resolve(MCP_TOOLS_DIR, `${n}.ts`), 'utf8')),
  );
}

describe('/docs/mcp page', () => {
  const html = render('https://mti.motiontic.com');

  it('gives the add command for this site and every section', () => {
    expect(html).toContain('claude mcp add --transport http mti https://mti.motiontic.com/mcp');
    expect(html).toContain('claude mcp add --transport http --scope user mti https://mti.motiontic.com/mcp');
    for (const id of ['connect', 'ask', 'rule', 'tools', 'priorities', 'sent', 'limits', 'remove'])
      expect(html).toContain(`id="mcp-${id}"`);
  });

  it('uses the site it is served from, so staging shows its own address', () => {
    expect(addCommand('https://ti-web-staging.example.workers.dev')).toBe(
      'claude mcp add --transport http mti https://ti-web-staging.example.workers.dev/mcp',
    );
  });

  it('lists exactly the tools the MCP server switches on, in its order', () => {
    expect(MCP_TOOLS.map((t) => t.name)).toEqual(enabledMcpTools());
    for (const t of MCP_TOOLS) expect(html).toContain(`<code>${t.name}</code>`);
  });

  it('marks the watchlist-changing tools with the watch scope and the rest with read', () => {
    for (const t of MCP_TOOLS) {
      const src = readFileSync(resolve(MCP_TOOLS_DIR, `${t.name}.ts`), 'utf8');
      expect(t.scope).toBe(/scope: 'mti:watch'/.test(src) ? 'mti:watch' : 'mti:read');
    }
  });

  it('says the agent rule is an instruction, not enforcement, and that no record is not safe', () => {
    expect(html).toContain(AGENT_RULE);
    expect(html).toContain('not a control');
    expect(html).toContain('It never means a package is safe.');
  });

  it('loads no third-party assets and has no inline style', () => {
    expect(html).not.toMatch(/<script|<img|<link|src="|\sstyle=/);
  });

  it('is linked from the footer', () => {
    const f = renderToString(
      <StaticRouter location="/">
        <Footer sourceCount={1} />
      </StaticRouter>,
    ).replace(/ data-discover="true"/g, '');
    expect(f).toContain('<a href="/docs/mcp">For coding agents</a>');
  });
});

/** Replaces the mocked Worker env in place (the route reads it at call time). */
function setEnv(vars: Record<string, string | undefined>) {
  for (const k of Object.keys(cf.env)) delete cf.env[k];
  Object.assign(cf.env, vars);
}

describe('/docs/mcp loader', () => {
  beforeEach(() => setEnv({}));

  const call = () => loader({ request: new Request('https://ti-web.acct.workers.dev/docs/mcp') } as never);

  it('answers 404 while MCP is switched off', () => {
    for (const v of [undefined, '0', 'true']) {
      setEnv({ MCP_ENABLED: v });
      let status = 0;
      try {
        call();
      } catch (e) {
        status = (e as { init?: { status?: number } }).init?.status ?? -1;
      }
      expect(status).toBe(404);
    }
  });

  it('serves the configured site origin when MCP is on', () => {
    setEnv({ MCP_ENABLED: '1', SITE_ORIGIN: 'https://mti.motiontic.com' });
    expect(call()).toEqual({ origin: 'https://mti.motiontic.com' });
  });
});
