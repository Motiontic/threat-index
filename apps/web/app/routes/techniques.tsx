import { Link } from 'react-router';
import { Chip, CreditList, EmptyState, NoRecords } from '../components/ui';
import { FilterChips, WorldPager, WorldSearch } from '../components/world';
import { ApiBadRequest } from '../data/api.server';
import { getData } from '../data/data.server';
import type { Credit, TechniqueSummary } from '../data/types';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import { AI_RISKS_PATH, FRAMEWORK_LABELS, FRAMEWORKS, isAiRisks, parseWorldParams } from '../lib/world';
import type { Route } from './+types/techniques';

const AI_RISKS_INTRO =
  'Risks from AI collected from published frameworks by the MIT AI Risk Repository, grouped into domains and subdomains.';

export async function loader({ request }: Route.LoaderArgs) {
  const url = new URL(request.url);
  const params = parseWorldParams(url.searchParams, { framework: FRAMEWORKS });
  const base = { origin: siteOrigin(request), params };
  try {
    const res = await getData(request).techniques(params);
    return { ...base, items: res.items, next: res.next, credits: res.credits };
  } catch (err) {
    if (err instanceof ApiBadRequest)
      return {
        ...base,
        items: [] as TechniqueSummary[],
        next: null as number | null,
        credits: [] as Credit[],
      };
    throw err;
  }
}

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('Not found') }];
  const { params, origin } = loaderData;
  if (isAiRisks(params.framework))
    return buildMeta({
      title: pageTitle('AI risks'),
      description: AI_RISKS_INTRO,
      path: '/techniques',
      origin,
      noindex: true,
    });
  return buildMeta({
    title: pageTitle('Techniques and weaknesses'),
    description: 'ATT&CK and ATLAS techniques, CAPEC attack patterns and CWE weaknesses.',
    path: '/techniques',
    origin,
    noindex: params.page > 1 || Boolean(params.q) || Boolean(params.framework),
  });
}

export default function Techniques({ loaderData }: Route.ComponentProps) {
  const { params, items, next, credits } = loaderData;
  const airisk = isAiRisks(params.framework);
  return (
    <div>
      <div className="page-head">
        <h1>{airisk ? 'AI risks' : 'Techniques and weaknesses'}</h1>
      </div>
      {airisk ? <p>{AI_RISKS_INTRO}</p> : null}
      <WorldSearch
        action="/techniques"
        params={params}
        label={airisk ? 'Search AI risks by ID or name' : 'Search techniques by ID or name'}
      />
      {/* AI risks are a separate list with its own menu link: no framework chips there, and no AI chip here. */}
      {airisk ? null : (
        <FilterChips
          path="/techniques"
          field="framework"
          params={params}
          chips={[
            { label: 'All', values: [] },
            ...FRAMEWORKS.filter((f) => f !== 'airisk').map((f) => ({
              label: FRAMEWORK_LABELS[f],
              values: [f],
            })),
          ]}
        />
      )}
      {items.length === 0 && !params.q && params.page === 1 ? (
        <NoRecords what={airisk ? 'AI risks' : 'techniques'} />
      ) : items.length === 0 ? (
        <EmptyState title={airisk ? 'No matching AI risks' : 'No matching techniques'}>
          <p>
            Try an ID such as {airisk ? 'AIR-2.2' : 'T1190'} or fewer words.{' '}
            <Link to={airisk ? AI_RISKS_PATH : '/techniques'}>Clear the search</Link>.
          </p>
        </EmptyState>
      ) : (
        <ul className="panel">
          {items.map((t) => (
            <li key={t.id} className="row">
              <span className="mono muted">{t.id}</span>
              <span className="row-main">
                <Link to={`/technique/${encodeURIComponent(t.id)}`}>{t.name}</Link>
              </span>
              <Chip>{FRAMEWORK_LABELS[t.framework]}</Chip>
            </li>
          ))}
        </ul>
      )}
      <WorldPager path="/techniques" params={params} page={params.page} next={next} />
      <CreditList credits={credits} />
    </div>
  );
}
