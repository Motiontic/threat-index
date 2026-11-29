import { UseCasesPage } from '../components/docs-pages';
import { requireMcp } from '../lib/docs.server';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import type { Route } from './+types/docs-mcp-use-cases';

export function loader({ request }: Route.LoaderArgs) {
  requireMcp();
  return { origin: siteOrigin(request) };
}

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('MCP use cases') }];
  return buildMeta({
    title: pageTitle('MCP use cases'),
    description:
      'Ways to use MTI from a coding agent: package checks, lockfile audits, CVE response, alerts and research.',
    path: '/docs/mcp/use-cases',
    origin: loaderData.origin,
  });
}

export default function DocsMcpUseCases() {
  return <UseCasesPage />;
}
