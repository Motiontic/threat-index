import { SOURCES } from '@ti/sources/registry';
import { PlatformDocsPage } from '../components/docs-pages';
import { mcpOn } from '../lib/docs.server';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import type { Route } from './+types/docs-platform';

export function loader({ request }: Route.LoaderArgs) {
  return { origin: siteOrigin(request), mcp: mcpOn(), sourceCount: SOURCES.length };
}

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('Use the website') }];
  return buildMeta({
    title: pageTitle('Use the website'),
    description: 'Search MTI, read a record, browse by type, watch records and get email alerts.',
    path: '/docs/platform',
    origin: loaderData.origin,
  });
}

export default function DocsPlatform({ loaderData }: Route.ComponentProps) {
  return <PlatformDocsPage mcp={loaderData.mcp} sourceCount={loaderData.sourceCount} />;
}
