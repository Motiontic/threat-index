import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { renderToString } from 'react-dom/server';
import { StaticRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const cf = vi.hoisted(() => ({ env: {} as Record<string, string | undefined> }));
vi.mock('cloudflare:workers', () => cf);
vi.mock('../app/data/data.server', () => ({ getData: () => ({ home: async () => null }) }));

import { AgentsDocsPage, DocsHubPage, PlatformDocsPage, UseCasesPage } from '../app/components/docs-pages';
import { McpBand } from '../app/components/mcp-band';
import { Footer, moreLinks } from '../app/components/shell';
import { docsCtx } from '../app/lib/docs.server';
import {
  AGENTS,
  BRIDGE_DOC_PATH,
  BRIDGE_PORT,
  BRIDGE_VERSION,
  bridgeClientMetadata,
  bridgeCommand,
  type DocsCtx,
} from '../app/lib/mcp-agents';
import { USE_CASE_GROUPS } from '../app/lib/mcp-use-cases';
import { loader as agentsLoader } from '../app/routes/docs-mcp-agents';
import { loader as useCasesLoader } from '../app/routes/docs-mcp-use-cases';
import { loader as bridgeLoader } from '../app/routes/oauth-mcp-remote';

const MCP_TOOLS_DIR = resolve(__dirname, '..', '..', 'mcp', 'src', 'tools');
const CTX: DocsCtx = {
  url: 'https://mti.motiontic.com/mcp',
  clientId: 'Ba3UDF2UwF2sEk4p',
  bridgeDoc: 'https://mti.motiontic.com/oauth/mcp-remote-client.json',
};

const html = (node: React.ReactNode, at = '/docs') =>
  renderToString(<StaticRouter location={at}>{node}</StaticRouter>).replace(/ data-discover="true"/g, '');

/** Replaces the mocked Worker env in place (loaders read it at call time). */
function setEnv(vars: Record<string, string | undefined>) {
  for (const k of Object.keys(cf.env)) delete cf.env[k];
  Object.assign(cf.env, vars);
}

function enabledMcpTools(): Set<string> {
  const index = readFileSync(resolve(MCP_TOOLS_DIR, 'index.ts'), 'utf8');
  const order = /TOOL_ORDER = \[([\s\S]*?)\] as const/.exec(index)?.[1] ?? '';
  const names = [...order.matchAll(/'(mti_[a-z_]+)'/g)].map((m) => m[1] as string);
  return new Set(
    names.filter((n) => /\benabled: true\b/.test(readFileSync(resolve(MCP_TOOLS_DIR, `${n}.ts`), 'utf8'))),
  );
}

/** What React's server renderer does to text: &, <, >, " and ' are escaped. */
const escapeHtml = (t: string) =>
  t
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');

const statusOf = (e: unknown) => (e as { init?: { status?: number } }).init?.status ?? -1;

beforeEach(() => setEnv({}));

describe('agent setup page', () => {
  const page = html(<AgentsDocsPage ctx={CTX} />, '/docs/mcp/agents');

  it('has a section and a table row for every agent, with unique ids', () => {
    const ids = AGENTS.map((a) => a.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const a of AGENTS) {
      expect(page).toContain(`id="agent-${a.id}"`);
      expect(page).toContain(`href="#agent-${a.id}"`);
    }
  });

  it('links each agent to its vendor documentation over https', () => {
    for (const a of AGENTS) expect(a.docs).toMatch(/^https:\/\/[a-z0-9.-]+\//);
  });

  it('puts MTI’s client ID in every agent that needs one, and shows it once on its own', () => {
    for (const a of AGENTS.filter(
      (x) => x.signIn === 'client-id' && !['cursor-cli', 'cline-cli'].includes(x.id),
    )) {
      expect(JSON.stringify(a.steps(CTX))).toContain(CTX.clientId);
    }
    expect(page).toContain(`<code>${CTX.clientId}</code>`);
  });

  it('says so when this site has no client ID, instead of printing an empty value', () => {
    const none = html(<AgentsDocsPage ctx={{ ...CTX, clientId: null }} />);
    expect(none).toContain('This site has no client ID set');
    expect(none).not.toContain('"clientId": ""');
  });

  it('pins the bridge version and port, and points it at this site’s sign-in file', () => {
    const cmd = bridgeCommand(CTX);
    expect(cmd).toContain(`mcp-remote@${BRIDGE_VERSION}`);
    expect(cmd).toContain(` ${CTX.url} ${BRIDGE_PORT} `);
    expect(cmd).toContain(`--client-metadata-url ${CTX.bridgeDoc}`);
    for (const a of AGENTS.filter((x) => x.signIn === 'bridge'))
      expect(JSON.stringify(a.steps(CTX))).toContain('mcp-remote@');
  });

  it('marks only Claude Code as tested until others are', () => {
    expect(AGENTS.filter((a) => a.tested).map((a) => a.id)).toContain('claude-code');
  });

  it('loads no third-party assets and has no inline style', () => {
    expect(page).not.toMatch(/<script|<img|<link|src="|\sstyle=/);
  });
});

describe('use cases', () => {
  const page = html(<UseCasesPage />, '/docs/mcp/use-cases');
  const tools = enabledMcpTools();

  it('names only tools the MCP server switches on', () => {
    for (const g of USE_CASE_GROUPS)
      for (const c of g.cases) for (const t of c.tools) expect(tools.has(t)).toBe(true);
  });

  it('renders every use case with its prompt', () => {
    for (const g of USE_CASE_GROUPS)
      for (const c of g.cases) {
        expect(page).toContain(`id="case-${c.id}"`);
        expect(page).toContain(escapeHtml(c.ask));
      }
  });
});

describe('docs home and platform guide', () => {
  it('hides the MCP links while MCP is off', () => {
    expect(html(<DocsHubPage mcp={false} />)).not.toContain('href="/docs/mcp');
    expect(html(<DocsHubPage mcp />)).toContain('href="/docs/mcp/agents"');
  });

  it('covers search, records, browsing, alerts and sources', () => {
    const p = html(<PlatformDocsPage mcp sourceCount={55} />, '/docs/platform');
    for (const id of ['search', 'record', 'browse', 'account', 'sources', 'agents'])
      expect(p).toContain(`id="docs-${id}"`);
    expect(p).toMatch(/55(<!-- -->)? sources/);
    expect(html(<PlatformDocsPage mcp={false} sourceCount={55} />)).not.toContain('id="docs-agents"');
  });
});

describe('landing page MCP block', () => {
  it('gives the add command and links to the docs', () => {
    const b = html(<McpBand origin="https://mti.motiontic.com" />, '/');
    expect(b).toContain('claude mcp add --transport http mti https://mti.motiontic.com/mcp');
    for (const to of ['/docs/mcp', '/docs/mcp/agents', '/docs/mcp/use-cases'])
      expect(b).toContain(`href="${to}"`);
  });
});

describe('navigation', () => {
  it('lists Docs under More and in the footer', () => {
    expect(moreLinks(55).map((l) => l.to)).toContain('/docs');
    expect(html(<Footer sourceCount={1} />, '/')).toContain('<a href="/docs">Docs</a>');
  });
});

describe('docs loaders', () => {
  const req = (path: string) => new Request(`https://ti-web.acct.workers.dev${path}`);

  it('answer 404 for the MCP pages while MCP is off', () => {
    for (const load of [agentsLoader, useCasesLoader]) {
      let status = 0;
      try {
        load({ request: req('/docs/mcp/agents') } as never);
      } catch (e) {
        status = statusOf(e);
      }
      expect(status).toBe(404);
    }
  });

  it('build the agent page from the configured site and client ID', () => {
    setEnv({ MCP_ENABLED: '1', SITE_ORIGIN: 'https://mti.motiontic.com', MCP_CLIENT_ID: 'Ba3UDF2UwF2sEk4p' });
    expect(docsCtx(req('/docs/mcp/agents'))).toEqual(CTX);
    setEnv({ MCP_ENABLED: '1', SITE_ORIGIN: 'https://mti.motiontic.com', MCP_CLIENT_ID: '<script>' });
    expect(docsCtx(req('/x')).clientId).toBeNull();
  });
});

describe('bridge sign-in file', () => {
  it('names its own URL as the client ID and allows only the bridge’s loopback port', () => {
    const m = bridgeClientMetadata('https://mti.motiontic.com');
    expect(m.client_id).toBe(`https://mti.motiontic.com${BRIDGE_DOC_PATH}`);
    expect(m.redirect_uris).toEqual([
      `http://localhost:${BRIDGE_PORT}/oauth/callback`,
      `http://127.0.0.1:${BRIDGE_PORT}/oauth/callback`,
    ]);
    expect(m.token_endpoint_auth_method).toBe('none');
    expect(new URL(m.client_uri).origin).toBe('https://mti.motiontic.com');
  });

  it('is served as JSON for the configured site, and 404 while MCP is off', async () => {
    const r404 = bridgeLoader({
      request: new Request('https://ti-web.acct.workers.dev/oauth/mcp-remote-client.json'),
    } as never);
    expect(r404.status).toBe(404);
    setEnv({ MCP_ENABLED: '1', SITE_ORIGIN: 'https://mti.motiontic.com' });
    const r = bridgeLoader({
      request: new Request('https://ti-web.acct.workers.dev/oauth/mcp-remote-client.json'),
    } as never);
    expect(r.status).toBe(200);
    expect(r.headers.get('content-type')).toContain('application/json');
    expect(((await r.json()) as { client_id: string }).client_id).toBe(
      'https://mti.motiontic.com/oauth/mcp-remote-client.json',
    );
  });
});
