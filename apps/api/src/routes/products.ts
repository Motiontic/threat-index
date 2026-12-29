import type { ProductSummary, WorldList } from '@ti/core/world-api';
import { Hono } from 'hono';
import { cachedPublic, guarded } from '../lib/cache';
import { creditsFor } from '../lib/credits';
import type { AppEnv } from '../lib/env';
import { displayFor } from '../lib/preview';
import {
  cacheKey,
  isListError,
  likePattern,
  PAGE_SIZE,
  parseListQuery,
  WORLD_TTL,
  type WorldEnv,
} from '../lib/world';

const route = new Hono<AppEnv>();

const SOURCE = 'cpe-dictionary';
const KINDS: Record<string, ProductSummary['kind']> = { a: 'application', o: 'os', h: 'hardware' };

interface ProductRow {
  key: string;
  name: string;
  vendor: string;
  product: string;
}

/**
 * Product names from NVD's CPE dictionary (`cpe_products`). A list of names only: it says nothing about which
 * products have vulnerabilities. Products NIST renamed are left out; the row they were renamed to is listed.
 * A search reads the whole table (about 155,000 rows, 40 ms), so it relies on the cache and the /v1/* limiter.
 */
route.get('/v1/products', (c) =>
  guarded(c, 'GET /v1/products', async () => {
    const env = c.env as WorldEnv;
    const query = parseListQuery(new URL(c.req.url), () => null);
    if (isListError(query)) return c.json({ error: query.error }, 400);
    const path = cacheKey('/v1/products', [
      ['page', query.page],
      ['q', query.q],
    ]);
    return cachedPublic(c, WORLD_TTL, path, async () => {
      const body: WorldList<ProductSummary> = { items: [], page: query.page, next: null, credits: [] };
      const display = await displayFor(env.SETTINGS, [SOURCE]);
      if ((display.get(SOURCE) ?? 'hidden') === 'hidden') return c.json(body);
      const binds: (string | number)[] = [PAGE_SIZE + 1, (query.page - 1) * PAGE_SIZE];
      let where = 'renamed_to IS NULL';
      let order = 'key';
      if (query.q !== undefined) {
        // CPE fields are lower case with `_` for a space: "internet explorer" is `internet_explorer`.
        const field = query.q.replace(/\s+/g, '_');
        where +=
          " AND (name LIKE ?3 ESCAPE '\\' OR product LIKE ?4 ESCAPE '\\' OR vendor LIKE ?4 ESCAPE '\\')";
        order = 'CASE WHEN product = ?5 THEN 0 WHEN vendor = ?5 THEN 1 ELSE 2 END, key';
        binds.push(likePattern(query.q), likePattern(field), field);
      }
      const rows =
        (
          await env.DB_ADVISORIES.prepare(
            `SELECT key, name, vendor, product FROM cpe_products WHERE ${where} ORDER BY ${order} LIMIT ?1 OFFSET ?2`,
          )
            .bind(...binds)
            .all<ProductRow>()
        ).results ?? [];
      body.items = rows.slice(0, PAGE_SIZE).map((r) => ({
        key: r.key,
        name: r.name,
        vendor: r.vendor,
        product: r.product,
        kind: KINDS[r.key.charAt(4)] ?? 'application',
      }));
      body.next = rows.length > PAGE_SIZE ? query.page + 1 : null;
      if (body.items.length > 0) body.credits = creditsFor([SOURCE], display);
      return c.json(body);
    });
  }),
);

export default route;
