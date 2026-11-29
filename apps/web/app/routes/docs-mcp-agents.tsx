import { AgentsDocsPage } from '../components/docs-pages';
import { docsCtx, requireMcp } from '../lib/docs.server';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import type { Route } from './+types/docs-mcp-agents';

export function loader({ request }: Route.LoaderArgs) {
  requireMcp();
  return { origin: siteOrigin(request), ctx: docsCtx(request) };
}

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('Connect your coding agent') }];
  return buildMeta({
    title: pageTitle('Connect your coding agent'),
    description:
      'Set up MTI in Claude Code, Cursor, Codex, VS Code, Gemini CLI, Zed, Windsurf, JetBrains, ChatGPT and more.',
    path: '/docs/mcp/agents',
    origin: loaderData.origin,
  });
}

export default function DocsMcpAgents({ loaderData }: Route.ComponentProps) {
  return <AgentsDocsPage ctx={loaderData.ctx} />;
}
