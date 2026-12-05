import { normaliseId } from '@ti/core/ids';
import { logEvent } from '@ti/core/log';
import { type Ecosystem, MAX_CHECK_PACKAGES } from '@ti/core/packages';
import type { comparerFor, inRange } from '@ti/core/versions';
import { SOURCE_BY_ID } from '@ti/sources/registry';
import { Hono } from 'hono';
import { requireUser } from '../lib/auth';
import { creditsFor } from '../lib/credits';
import type { AppEnv } from '../lib/env';
import { ENTRY_FIX_COMMITS, fixItemsFrom, readFixRows } from '../lib/fixes';
import { buildAnswer, emptyAnswer } from '../lib/packages-answer';
import { readCheckBody } from '../lib/packages-input';
import { loadPackageData } from '../lib/packages-lookup';
import { DEFAULT_RULES } from '../lib/packages-match';
import { chargeQuota, DAILY_PACKAGE_QUOTA, refundQuota } from '../lib/packages-quota';
import { displayFor, type ReadEnv } from '../lib/preview';

export interface PackagesDeps {
  now?: () => Date;
  versions?: { inRange: typeof inRange; comparerFor: typeof comparerFor };
}

const MAX_BODY_BYTES = 1024 * 1024;
const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/;
export const MAX_RECORD_RANGES = 50;
const MAX_RECORDS = 20;

interface AdvisoryDbRow {
  source: string;
  source_id: string;
  vuln_key: string;
  summary: string | null;
  severity: string | null;
  reviewed: number;
  malicious: number;
  url: string | null;
  published: string | null;
  modified: string;
}
interface RangeDbRow {
  source: string;
  source_id: string;
  ecosystem: string;
  name: string;
  range_type: string;
  introduced: string;
  fixed: string | null;
  last_affected: string | null;
}

type Outcome = 'ok' | 'all_rejected' | 'quota_exceeded' | 'quota_unavailable' | 'failed';

/**
 * POST /v1/packages/check: up to 1,000 packages against MTI's own data. Stores nothing but a usage count,
 * logs only counts and timing, and makes no outbound calls: it reads D1 and the SETTINGS KV only.
 */
export function createPackagesRoute(deps: PackagesDeps = {}): Hono<AppEnv> {
  const route = new Hono<AppEnv>();
  const clock = deps.now ?? (() => new Date());
  const rules = deps.versions ?? DEFAULT_RULES;

  // Every answer, 401 included, carries no-store.
  route.use('/v1/packages/check', async (c, next) => {
    c.header('Cache-Control', 'no-store');
    await next();
    c.res.headers.set('Cache-Control', 'no-store');
  });

  route.post('/v1/packages/check', requireUser, async (c) => {
    const t0 = Date.now();
    const now = clock();
    const env = c.env as unknown as ReadEnv;
    const userId = c.get('userId');

    // Body: size, then JSON, then the envelope.
    const declared = Number(c.req.header('content-length'));
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES)
      return c.json({ error: 'body_too_large' }, 413);
    const bytes = await c.req.arrayBuffer();
    if (bytes.byteLength > MAX_BODY_BYTES) return c.json({ error: 'body_too_large' }, 413);
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      return c.json({ error: 'invalid_body' }, 400);
    }
    const read = readCheckBody(parsed);
    if (!read.ok) {
      return read.error === 'too_many_packages'
        ? c.json({ error: 'too_many_packages', max: MAX_CHECK_PACKAGES }, 400)
        : c.json({ error: 'invalid_body' }, 400);
    }
    const { entries, rejected, needsRelease } = read;

    const log = (outcome: Outcome, f: Record<string, number> = {}) =>
      logEvent('info', 'packages_check', {
        requestId: c.get('requestId'),
        outcome,
        checked: entries.length,
        matched: 0,
        rejected: rejected.length,
        uncertain: 0,
        confusion: 0,
        unknownNames: 0,
        ecosystems: 0,
        ms: Date.now() - t0,
        msQuota: 0,
        msLookup: 0,
        msMatch: 0,
        ...f,
      });

    if (entries.length === 0) {
      log('all_rejected');
      return c.json(emptyAnswer(rejected, now, needsRelease));
    }

    // Quota: fails closed.
    const tQuota = Date.now();
    let charge: Awaited<ReturnType<typeof chargeQuota>>;
    try {
      charge = await chargeQuota(env.DB_USERS, userId, entries.length, now);
    } catch {
      log('quota_unavailable', { msQuota: Date.now() - tQuota });
      c.header('Retry-After', '30');
      return c.json({ error: 'quota_unavailable' }, 503);
    }
    const msQuota = Date.now() - tQuota;
    if (!charge.ok) {
      log('quota_exceeded', { msQuota });
      c.header('Retry-After', String(charge.retryAfter));
      return c.json(
        {
          error: 'quota_exceeded',
          limit: DAILY_PACKAGE_QUOTA,
          remaining: charge.remaining,
          retryAfter: charge.retryAfter,
        },
        429,
      );
    }

    try {
      const names = new Map<Ecosystem, string[]>();
      for (const e of entries) {
        const list = names.get(e.ref.ecosystem);
        if (list) list.push(e.ref.name);
        else names.set(e.ref.ecosystem, [e.ref.name]);
      }
      const tLookup = Date.now();
      const data = await loadPackageData(env, names);
      const msLookup = Date.now() - tLookup;
      const tMatch = Date.now();
      const { response, stats } = buildAnswer({
        entries,
        rejected,
        needsRelease,
        data,
        now,
        origin: env.SITE_ORIGIN,
        rules,
      });
      log('ok', { ...stats, msQuota, msLookup, msMatch: Date.now() - tMatch });
      return c.json(response);
    } catch (err) {
      // Give the charge back, then answer like `guarded()`: the route and the error name only.
      const refund = refundQuota(env.DB_USERS, userId, entries.length, now).catch(() =>
        logEvent('error', 'packages_refund_failed'),
      );
      try {
        c.executionCtx.waitUntil(refund);
      } catch {
        await refund;
      }
      logEvent('error', 'guarded_failed', {
        requestId: c.get('requestId'),
        route: 'POST /v1/packages/check',
        name: err instanceof Error ? err.name : 'unknown',
      });
      log('failed', { msQuota });
      return c.json({ error: 'internal' }, 500);
    }
  });

  // Every answer carries no-store, like the check.
  route.use('/v1/packages/advisories/*', async (c, next) => {
    c.header('Cache-Control', 'no-store');
    await next();
    c.res.headers.set('Cache-Control', 'no-store');
  });

  /**
   * GET /v1/packages/advisories/:id: the active package records MTI holds for an id that has no entry page,
   * found by `vuln_key` (index) or `source_id` (primary key, per visible source). Licence rules as in the
   * check: hidden sources are dropped; a link-only source gives id, source and url only.
   */
  route.get('/v1/packages/advisories/:id', requireUser, async (c) => {
    const raw = c.req.param('id');
    if (!ADVISORY_ID.test(raw)) return c.json({ error: 'invalid_id' }, 400);
    const id = normaliseId(raw);
    const env = c.env as unknown as ReadEnv;
    const display = await displayFor(env.SETTINGS, [...SOURCE_BY_ID.keys()]);
    const visibleIds = [...display].filter(([, mode]) => mode !== 'hidden').map(([s]) => s);
    if (visibleIds.length === 0) return c.json({ error: 'not_found' }, 404);
    const cols =
      'source, source_id, vuln_key, summary, severity, reviewed, malicious, url, published, modified';
    // Each read is capped one past MAX_RECORDS, so a widely shipped CVE can't make it read every row.
    const cap = MAX_RECORDS + 1;
    const [byKey, byId] = await env.DB_ADVISORIES.batch<AdvisoryDbRow>([
      env.DB_ADVISORIES.prepare(
        `SELECT ${cols} FROM package_advisories WHERE vuln_key = ?1 AND status = 'active' AND source IN (SELECT value FROM json_each(?2)) ORDER BY source, source_id LIMIT ${cap}`,
      ).bind(id, JSON.stringify(visibleIds)),
      env.DB_ADVISORIES.prepare(
        `SELECT ${cols} FROM package_advisories WHERE source IN (SELECT value FROM json_each(?2)) AND source_id = ?1 AND status = 'active' LIMIT ${cap}`,
      ).bind(id, JSON.stringify(visibleIds)),
    ]);
    const seen = new Set<string>();
    const found: AdvisoryDbRow[] = [];
    for (const r of [...(byKey?.results ?? []), ...(byId?.results ?? [])]) {
      const k = `${r.source}\u0000${r.source_id}`;
      if (seen.has(k) || (display.get(r.source) ?? 'hidden') === 'hidden') continue;
      seen.add(k);
      found.push(r);
    }
    found.sort((a, b) => (a.source + a.source_id < b.source + b.source_id ? -1 : 1));
    const records = found.slice(0, MAX_RECORDS);
    const truncated = found.length > MAX_RECORDS;
    if (records.length === 0) return c.json({ error: 'not_found' }, 404);

    const full = records.filter((r) => display.get(r.source) === 'full');
    // An empty D1 batch can be rejected: skip it when every record is link-only.
    const ranges =
      full.length === 0
        ? []
        : await env.DB_ADVISORIES.batch<RangeDbRow>(
            full.map((r) =>
              env.DB_ADVISORIES.prepare(
                `SELECT source, source_id, ecosystem, name, range_type, introduced, fixed, last_affected FROM affected
           WHERE source = ?1 AND source_id = ?2 ORDER BY ecosystem, name, range_no LIMIT ${MAX_RECORD_RANGES}`,
              ).bind(r.source, r.source_id),
            ),
          );
    const rangesOf = new Map(
      full.map((r, i) => [`${r.source}\u0000${r.source_id}`, ranges[i]?.results ?? []]),
    );
    // Fix commits of the vulnerabilities these records belong to, with the entry route's licence filtering.
    const fixCommits = fixItemsFrom(
      await readFixRows(
        env.DB_ADVISORIES,
        records.map((r) => r.vuln_key),
      ),
      (s) => (display.get(s) ?? 'hidden') !== 'hidden',
      ENTRY_FIX_COMMITS,
    );
    return c.json({
      asOf: clock().toISOString(),
      id,
      truncated,
      records: records.map((r) =>
        display.get(r.source) === 'full'
          ? {
              source: r.source,
              sourceId: r.source_id,
              status: 'active',
              key: r.vuln_key,
              severity: r.severity,
              summary: r.summary,
              malicious: r.malicious === 1,
              reviewed: r.reviewed === 1,
              url: r.url,
              published: r.published,
              modified: r.modified,
              affected: (rangesOf.get(`${r.source}\u0000${r.source_id}`) ?? []).map((a) => ({
                ecosystem: a.ecosystem,
                name: a.name,
                type: a.range_type,
                introduced: a.introduced,
                fixed: a.fixed,
                lastAffected: a.last_affected,
              })),
            }
          : { source: r.source, sourceId: r.source_id, url: r.url },
      ),
      fixCommits,
      credits: creditsFor(
        [
          ...new Set([
            ...records.map((r) => r.source),
            ...fixCommits.flatMap((f) => f.evidence.map((e) => e.source)),
          ]),
        ].sort(),
        display,
      ),
    });
  });

  return route;
}

export default createPackagesRoute();
