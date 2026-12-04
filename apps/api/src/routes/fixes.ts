import type { FixesResponse } from '@ti/core/api';
import { Hono } from 'hono';
import { requireUser } from '../lib/auth';
import { guarded } from '../lib/cache';
import { creditsFor } from '../lib/credits';
import type { AppEnv } from '../lib/env';
import {
  cursorAfter,
  evidenceSources,
  type FixDbRow,
  fixesQuery,
  parseFixesParams,
  toFixItem,
} from '../lib/fixes';
import { displayFor, type ReadEnv } from '../lib/preview';
import { resolveKey } from '../lib/resolve-key';

const route = new Hono<AppEnv>();

/**
 * GET /v1/fixes (signed in): the fix commits and PRs MTI holds, filtered and paged by a keyset cursor
 * (SPEC fix-commits, part C). Evidence from hidden sources is removed, and a row left with none is not returned,
 * so a page can hold fewer than `limit` items while a cursor still follows. Never cached.
 */
route.get('/v1/fixes', requireUser, (c) =>
  guarded(c, 'GET /v1/fixes', async () => {
    const env = c.env as ReadEnv;
    const parsed = parseFixesParams(new URL(c.req.url).searchParams);
    if (!parsed.ok) return c.json({ error: 'bad_param', param: parsed.param }, 400);
    const p = parsed.params;
    // A cold id (package records only) has no `vulns` row; its fix rows are keyed by the id itself.
    const vulnKey = p.vuln === undefined ? undefined : ((await resolveKey(env, p.vuln)) ?? p.vuln);
    const q = fixesQuery(p, vulnKey);
    const rows =
      (
        await env.DB_ADVISORIES.prepare(q.sql)
          .bind(...q.binds)
          .all<FixDbRow>()
      ).results ?? [];
    const page = rows.slice(0, p.limit);
    const display = await displayFor(env.SETTINGS, evidenceSources(page));
    const visible = (id: string) => (display.get(id) ?? 'hidden') !== 'hidden';
    const items = page.flatMap((r) => toFixItem(r, visible) ?? []);
    const last = page[page.length - 1];
    const body: FixesResponse = {
      asOf: new Date().toISOString(),
      items,
      ...(rows.length > p.limit && last ? { cursor: cursorAfter(p, last) } : {}),
      credits: creditsFor(
        items.flatMap((i) => i.evidence.map((e) => e.source)),
        display,
      ),
    };
    c.header('cache-control', 'private, no-store');
    return c.json(body);
  }),
);

export default route;
