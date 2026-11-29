import { ComingSoon } from '../components/coming-soon';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import { requireToolsEnabled } from '../lib/tools-switch.server';
import type { Route } from './+types/tools-package';

/** Stub: 404 with TOOLS_ENABLED off, "Coming soon" with it on. The registry lands in its own change. */
export function loader({ request }: Route.LoaderArgs) {
  requireToolsEnabled();
  return { origin: siteOrigin(request) };
}

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('Software') }];
  return buildMeta({
    title: pageTitle('Software'),
    description: 'Vulnerabilities, exploitation signals and breaches for software.',
    path: '/tools/pkg',
    origin: loaderData.origin,
    noindex: true,
  });
}

export default function Tools() {
  return <ComingSoon title="Software" />;
}
