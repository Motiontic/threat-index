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
 * The key fix rows are stored under for an id: the key a fix record with this id was stored under (a GHSA or PYSEC
 * record is keyed by its CVE alias, a GO record with only a linked CVE page by that CVE), otherwise the hot key when
 * MTI holds the vulnerability, otherwise the id itself. The fix_refs lookup uses its primary key (source, source_id).
 */
async function fixVulnKey(env: ReadEnv, id: string): Promise<string> {
  // The fix records' own key first: a record with no CVE alias but one linked CVE page stores its fixes under that
  // CVE (SPEC fix-sources-cve, defect 4) while staying its own vulnerability.
  const row = await env.DB_ADVISORIES.prepare(
    // Deterministic when records of one id carry different keys: a CVE key first, then by source.
    "SELECT vuln_key FROM fix_refs WHERE source IN ('osv', 'github-advisory-db', 'cve-list', 'nvd') AND source_id = ?1 ORDER BY vuln_key NOT LIKE 'CVE-%', source, vuln_key LIMIT 1",
  )
    .bind(id)
    .first<{ vuln_key: string }>();
  if (row) return row.vuln_key;
  return (await resolveKey(env, id)) ?? id;
}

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
    const vulnKey = p.vuln === undefined ? undefined : await fixVulnKey(env, p.vuln);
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
