// Loader helpers for the docs pages.
import { env } from 'cloudflare:workers';
import { data } from 'react-router';
import { BRIDGE_DOC_PATH, type DocsCtx } from './mcp-agents';
import { siteOrigin } from './site.server';

/** True when this deploy serves MCP (`MCP_ENABLED` is "1"). */
export function mcpOn(): boolean {
  return env.MCP_ENABLED === '1';
}

/** MCP pages answer 404 while MCP is switched off: they would describe a server that answers 404. */
export function requireMcp(): void {
  if (!mcpOn()) throw data(null, { status: 404 });
}

/** The addresses and IDs the agent setup page shows, for the site it is served from. */
export function docsCtx(request: Request): DocsCtx {
  const origin = siteOrigin(request);
  const clientId = (env.MCP_CLIENT_ID ?? '').trim();
  return {
    url: new URL('/mcp', origin).toString(),
    clientId: /^[A-Za-z0-9_-]{4,64}$/.test(clientId) ? clientId : null,
    bridgeDoc: new URL(BRIDGE_DOC_PATH, origin).toString(),
  };
}
