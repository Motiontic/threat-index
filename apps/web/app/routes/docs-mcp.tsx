import { env } from 'cloudflare:workers';
import { data } from 'react-router';
import { McpDocsPage } from '../components/mcp-docs-page';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import type { Route } from './+types/docs-mcp';

/** Not found while MCP is switched off: the page would describe a server that answers 404. */
export function loader({ request }: Route.LoaderArgs) {
  if (env.MCP_ENABLED !== '1') throw data(null, { status: 404 });
  return { origin: siteOrigin(request), toolsEnabled: env.TOOLS_ENABLED === '1' };
}

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('Use MTI from your coding agent') }];
  return buildMeta({
    title: pageTitle('Use MTI from your coding agent'),
    description:
      'Connect Claude Code or another MCP client to MTI: check packages before installing them, check lockfiles, and watch packages for new problems.',
    path: '/docs/mcp',
    origin: loaderData.origin,
  });
}

export default function DocsMcp({ loaderData }: Route.ComponentProps) {
  return <McpDocsPage origin={loaderData.origin} toolsEnabled={loaderData.toolsEnabled} />;
}
