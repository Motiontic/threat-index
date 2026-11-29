import { mcpOn } from '../lib/docs.server';
import { bridgeClientMetadata } from '../lib/mcp-agents';
import { siteOrigin } from '../lib/site.server';
import type { Route } from './+types/oauth-mcp-remote';

/**
 * The mcp-remote bridge's client ID metadata document (/docs/mcp/agents). MTI's sign-in service fetches it
 * when the bridge signs in; it allows only the bridge's fixed loopback port. 404 while MCP is switched off.
 */
export function loader({ request }: Route.LoaderArgs) {
  const headers = { 'Content-Type': 'application/json; charset=utf-8', 'X-Content-Type-Options': 'nosniff' };
  if (!mcpOn()) return new Response('{"error":"not_found"}', { status: 404, headers });
  return new Response(JSON.stringify(bridgeClientMetadata(siteOrigin(request))), {
    status: 200,
    headers: { ...headers, 'Cache-Control': 'public, max-age=300' },
  });
}
