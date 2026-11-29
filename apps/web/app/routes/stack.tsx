import { data, redirect } from 'react-router';
import { ComingSoon } from '../components/coming-soon';
import { getAccount } from '../data/data.server';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import { requireToolsEnabled } from '../lib/tools-switch.server';
import type { Route } from './+types/stack';

const SIGN_IN = '/sign-in?redirect_url=%2Fstack';
const NO_STORE = { 'Cache-Control': 'private, no-store' };

/** Stub. Switch off: 404. Signed out: sign-in. Otherwise "Coming soon". Always private and no-store. */
export async function loader(args: Route.LoaderArgs) {
  requireToolsEnabled();
  const account = await getAccount(args);
  if (!account) throw redirect(SIGN_IN);
  return data({ origin: siteOrigin(args.request) }, { headers: NO_STORE });
}

export const headers: Route.HeadersFunction = () => NO_STORE;

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('My Stack') }, { name: 'robots', content: 'noindex' }];
  return buildMeta({
    title: pageTitle('My Stack'),
    description: 'The software you run, and what has happened to it.',
    path: '/stack',
    origin: loaderData.origin,
    noindex: true,
  });
}

export default function Stack() {
  return <ComingSoon title="My Stack" />;
}
