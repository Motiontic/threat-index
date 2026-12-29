import { Link } from 'react-router';
import { Chip, CreditList, EmptyState, NoRecords } from '../components/ui';
import { WorldPager, WorldSearch } from '../components/world';
import { ApiBadRequest } from '../data/api.server';
import { getData } from '../data/data.server';
import type { Credit, ProductSummary } from '../data/types';
import { buildMeta, pageTitle } from '../lib/seo';
import { siteOrigin } from '../lib/site.server';
import { PRODUCT_KIND_LABELS, parseWorldParams } from '../lib/world';
import type { Route } from './+types/products';

export async function loader({ request }: Route.LoaderArgs) {
  const params = parseWorldParams(new URL(request.url).searchParams);
  const base = { origin: siteOrigin(request), params };
  try {
    const res = await getData(request).products(params);
    return { ...base, items: res.items, next: res.next, credits: res.credits };
  } catch (err) {
    if (err instanceof ApiBadRequest)
      return {
        ...base,
        items: [] as ProductSummary[],
        next: null as number | null,
        credits: [] as Credit[],
      };
    throw err;
  }
}

export function meta({ loaderData }: Route.MetaArgs) {
  if (!loaderData) return [{ title: pageTitle('Not found') }];
  const { params, origin } = loaderData;
  return buildMeta({
    title: pageTitle('Products'),
    description: 'Software and hardware product names from NVD’s CPE dictionary.',
    path: '/products',
    origin,
    noindex: params.page > 1 || Boolean(params.q),
  });
}

/** Searches MTI for the product's own name (`internet_explorer` → "internet explorer"). */
const searchHref = (p: ProductSummary) =>
  `/search?${new URLSearchParams({ q: p.product.replaceAll('_', ' ') })}`;

export default function Products({ loaderData }: Route.ComponentProps) {
  const { params, items, next, credits } = loaderData;
  return (
    <div>
      <div className="page-head">
        <h1>Products</h1>
      </div>
      <p>
        Software and hardware names from NVD’s CPE dictionary. A product listed here may have no known
        vulnerabilities. Choose one to search MTI for records that mention its name; the search can miss
        records that spell it differently.
      </p>
      <WorldSearch action="/products" params={params} label="Search products by name or vendor" />
      {items.length === 0 && !params.q && params.page === 1 ? (
        <NoRecords what="products" />
      ) : items.length === 0 ? (
        <EmptyState title="No matching products">
          <p>
            Try fewer words. <Link to="/products">Clear the search</Link>.
          </p>
        </EmptyState>
      ) : (
        <ul className="panel">
          {items.map((p) => (
            <li key={p.key} className="row">
              <span className="row-main">
                <Link to={searchHref(p)}>{p.name}</Link>
              </span>
              <span className="mono muted">
                {p.vendor}/{p.product}
              </span>
              <Chip>{PRODUCT_KIND_LABELS[p.kind]}</Chip>
            </li>
          ))}
        </ul>
      )}
      <WorldPager path="/products" params={params} page={params.page} next={next} />
      <CreditList credits={credits} />
    </div>
  );
}
