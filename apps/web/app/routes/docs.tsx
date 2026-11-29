import { DocsHubPage } from '../components/docs-pages';
import { mcpOn } from '../lib/docs.server';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import type { Route } from './+types/docs';

export function loader({ request }: Route.LoaderArgs) {
  return { origin: siteOrigin(request), mcp: mcpOn() };
}

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('Docs') }];
  return buildMeta({
    title: pageTitle('Docs'),
    description: 'How to use MTI on the web and from your coding agent.',
    path: '/docs',
    origin: loaderData.origin,
  });
}

export default function Docs({ loaderData }: Route.ComponentProps) {
  return <DocsHubPage mcp={loaderData.mcp} />;
}
