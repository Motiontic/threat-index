/**
 * affected-backfill, recovery pass (`{ only: 'recover' }`): sends the package rows that load jobs left out.
 *
 * Until 18 Dec 2026 an update job over `UPDATE_PACKAGE_WRITE_CAP` dropped every package row it built, and an archive
 * update or a first load still drops them all. Each such job now leaves a pending marker
 * (`lake/state/affected-backfill/pending/<source>/<job>.json`, written by ti-api on complete); a request can name more
 * jobs (`jobs: { <source>: [<job id>, ...] }`) for drops from before the markers existed.
 *
 * For each source with pending jobs it reads the records those jobs wrote to the lake (newest copy per record among
 * them, from the start: no cursor), reads the stored `package_advisories` rows of the source, and sorts every record
 * into one of:
 * - `missing`: it has packages and no stored row;
 * - `stale`: the stored row is older (or differs by the malicious flag);
 * - `current`: the stored row is the same or newer; nothing to send.
 * A `missing` or `stale` record is sent whole through `packageWrites` with its stored rows: every range, a delete for
 * each stored range it no longer has (all of them for a withdrawn record), then its `package_advisories` row.
 *
 * It keeps no cursor. Every run re-reads D1, so a record once written is `current` and a rerun sends nothing twice.
 * A source's markers are removed only by a run that finds nothing `missing` or `stale` for it, so a run that stopped
 * at the cap, or whose chunks did not load, is picked up again by the next run. The collector's 02:30 cron starts the
 * pass while any marker exists (apps/collector/src/daily-jobs.ts).
 *
 * Its cap is this environment's `AFFECTED_RECOVER_DAILY_CAP` (ti-api stamps it into the request; unset is 600,000, the
 * main and malicious passes' `DAILY_WRITE_CAP`). All three passes count each other's writes today against their own
 * cap (each reads the others' state), so together they never pass the largest cap. ti-api also stamps the D1 meter as
 * the job starts, and the reserve for the rest of the day's normal writes, sized from the measured normal writes of the
 * last split days (`steadyReserve`, 200,000 to 500,000, normalWriteReserve in @ti/core/budget): the pass sends at most
 * `min(cap, WATCHDOG_WRITE_LINE - meterAtStart - steadyReserve)`, so it and the feeds stay under the line together,
 * whatever the cap. Until 19 Dec 2026 the reserve was a flat 200,000, and Ubuntu's update jobs took the day past the
 * line an hour after day 1's 852,862 units. `dryRun: true`
 * counts and writes `jobs/<id>/counts.json` and `jobs/<id>/recover-ids.tsv` (`<id>\t<job>\tmissing|stale`, the same
 * shape as the 18 Dec measurement) and changes nothing else.
 */

import { MAX_RECOVER_STEADY_RESERVE, RECOVER_STEADY_RESERVE, recoverWatchdogRoom } from '@ti/core/budget';
import { normaliseId } from '@ti/core/ids';
import type { InboxRow } from '@ti/core/inbox';
import { MAX_ROWS_PER_CHUNK } from '@ti/core/inbox';
import { PENDING_PACKAGE_PREFIX, pendingPackageKey } from '@ti/core/r2-keys';
import { affectedRows, packageCost, packageWrites } from '@ti/linker/affected';
import { loadParser } from '@ti/parsers/load';
import { checkEgress } from '../lib/egress.ts';
import { writeInboxChunks } from '../lib/inbox.ts';
import type { Job, JobContext, JobDeps } from '../types.ts';
import {
  type BackfillLimits,
  type BackfillState,
  type Copy,
  cmp,
  DAILY_WRITE_CAP,
  loadHistory,
  MALICIOUS_STATE_KEY,
  packageSources,
  parseState,
  RECOVER_STATE_KEY,
  RUN_BUDGET_MS,
  STATE_KEY,
} from './affected-backfill.ts';

export { RECOVER_STATE_KEY };

export interface RecoverOptions {
  /** Load jobs whose package rows to recover, by source, on top of the pending markers. */
  jobs?: Readonly<Record<string, readonly string[]>>;
  /** Only these sources' pending jobs. */
  sources?: readonly string[];
  dryRun?: boolean;
  /** Today's D1 meter as the job started (ti-api). Unset: no stop short of the watchdog line, only the cap. */
  meterAtStart?: number;
  /**
   * What to leave under the line for the rest of the day's normal writes (ti-api: the measured normal writes of the
   * last split days, 200,000 to 500,000). Clamped to that range here too. Unset: RECOVER_STEADY_RESERVE.
   */
  steadyReserve?: number;
}

type Verdict = 'missing' | 'stale';

/**
 * Write runs in a row that may still find work for one source before each run logs `recovery not converging`. Ubuntu's
 * 14 M units take about 24 nights at 600k (about 14 at 1 M), so the warning starts past that.
 */
export const STUCK_RUNS = 30;

export interface RecoverCounts {
  jobId: string;
  createdAt: string;
  dryRun: boolean;
  dailyWriteCap: number;
  /** The meter ti-api saw at start, and what the watchdog line left this run (null: no meter given). */
  meterAtStart: number | null;
  /** What this run left for the rest of the day's normal writes (null: no meter given, so no stop short of the line). */
  steadyReserve: number | null;
  watchdogRoom: number | null;
  sources: Record<
    string,
    {
      jobs: string[];
      records: number;
      missing: number;
      stale: number;
      current: number;
      /** Records whose rows went out this run (0 on a dry run). */
      sent: number;
      /** Meter units: sent, or on a dry run what sending every missing and stale record would cost (deletes aside). */
      units: number;
      byJob: Record<string, { missing: number; stale: number }>;
      done: boolean;
    }
  >;
  /** Markers for sources that are not package sources: removed, their rows are not `affected` rows. */
  ignored: string[];
}

type Row = Record<string, unknown>;

const DEFAULT_LIMITS: BackfillLimits = { dailyWriteCap: DAILY_WRITE_CAP, runBudgetMs: RUN_BUDGET_MS };

/** `<source>/<job>.json` under the pending prefix, or null. */
function parseMarkerKey(key: string): { source: string; job: string } | null {
  const m = /^([a-z0-9][a-z0-9-]{0,63})\/([0-9A-HJKMNP-TV-Z]{26}(?:-[0-9]{1,5})?)\.json$/.exec(
    key.slice(PENDING_PACKAGE_PREFIX.length),
  );
  return m ? { source: m[1] as string, job: m[2] as string } : null;
}

export async function recover(
  job: Job,
  ctx: JobContext,
  jobDeps: JobDeps = {},
  limits: BackfillLimits = DEFAULT_LIMITS,
  opts: RecoverOptions = {},
): Promise<void> {
  const now = jobDeps.now ?? (() => new Date());
  await checkEgress('affected-backfill', jobDeps);
  const started = now().getTime();
  const today = now().toISOString().slice(0, 10);
  const dry = opts.dryRun === true;

  const stored = await ctx.api.getObject(RECOVER_STATE_KEY);
  const state: BackfillState = stored
    ? parseState(stored)
    : { v: 1, countedBy: job.id, day: today, writesToday: 0, sources: {} };
  if (state.day !== today) {
    state.day = today;
    state.writesToday = 0;
  }
  let othersToday = 0;
  for (const key of [STATE_KEY, MALICIOUS_STATE_KEY]) {
    const bytes = await ctx.api.getObject(key);
    const other = bytes ? parseState(bytes) : null;
    if (other && other.day === today) othersToday += other.writesToday;
  }
  let remaining = limits.dailyWriteCap - state.writesToday - othersToday;
  // The meter already holds what loaded today, this pass's earlier chunks included; the reserve is for the rest of
  // the day's steady writes, which are never stopped.
  // Clamped as ti-api sets it (normalWriteReserve), whatever a request says.
  const steadyReserve = Math.min(
    MAX_RECOVER_STEADY_RESERVE,
    Math.max(RECOVER_STEADY_RESERVE, opts.steadyReserve ?? RECOVER_STEADY_RESERVE),
  );
  const watchdogRoom =
    opts.meterAtStart === undefined ? null : recoverWatchdogRoom(opts.meterAtStart, steadyReserve);
  if (watchdogRoom !== null && watchdogRoom < remaining) {
    ctx.log('watchdog line', {
      meterAtStart: opts.meterAtStart,
      steadyReserve,
      room: Math.max(0, watchdogRoom),
      cap: remaining,
    });
    remaining = watchdogRoom;
  }

  // Pending jobs by source: the markers, then the request's jobs (written as markers on a write run, so a run that
  // stops short is carried on by the cron).
  const known = new Set(packageSources().map((s) => s.id));
  const pending = new Map<string, Set<string>>();
  const markers = new Map<string, string[]>();
  const ignored: string[] = [];
  for await (const o of ctx.api.list(PENDING_PACKAGE_PREFIX)) {
    const m = parseMarkerKey(o.key);
    if (!m) continue;
    if (!known.has(m.source)) {
      ignored.push(o.key);
      continue;
    }
    if (!pending.has(m.source)) pending.set(m.source, new Set());
    pending.get(m.source)?.add(m.job);
    markers.set(m.source, [...(markers.get(m.source) ?? []), o.key]);
  }
  for (const [source, jobs] of Object.entries(opts.jobs ?? {})) {
    if (!known.has(source)) throw new Error(`affected-backfill: ${source} is not a package source`);
    for (const id of jobs) {
      if (!pending.has(source)) pending.set(source, new Set());
      if (pending.get(source)?.has(id)) continue;
      pending.get(source)?.add(id);
      const key = pendingPackageKey(source, id);
      if (!dry)
        await ctx.api.putObject(
          key,
          JSON.stringify({ source, job: id, kind: 'request', rows: null, at: now().toISOString() }),
          'application/json',
        );
      markers.set(source, [...(markers.get(source) ?? []), key]);
    }
  }
  if (opts.sources)
    for (const id of opts.sources)
      if (!known.has(id)) throw new Error(`affected-backfill: ${id} is not a package source`);

  const counts: RecoverCounts = {
    jobId: job.id,
    createdAt: now().toISOString(),
    dryRun: dry,
    dailyWriteCap: limits.dailyWriteCap,
    meterAtStart: opts.meterAtStart ?? null,
    steadyReserve: opts.meterAtStart === undefined ? null : steadyReserve,
    watchdogRoom,
    sources: {},
    ignored,
  };
  const ids: string[] = [];
  const chunks: InboxRow[][] = [];
  let current: InboxRow[] = [];
  const flush = () => {
    if (current.length > 0) chunks.push(current);
    current = [];
  };
  let emitted = 0;
  let stopped = false;

  for (const source of packageSources(opts.sources)) {
    const jobs = pending.get(source.id);
    if (!jobs || jobs.size === 0) continue;
    const parser = await loadParser(source.parser as string);
    const h = await loadHistory(source, parser, job, ctx, jobDeps, jobs);
    const storedBy = new Map<string, Row>();
    for await (const r of ctx.api.allRows('package_advisories', { source: source.id }))
      storedBy.set(String(r.source_id), r);

    const c: RecoverCounts['sources'][string] = {
      jobs: [...jobs].sort(),
      records: h.latest.size,
      missing: 0,
      stale: 0,
      current: 0,
      sent: 0,
      units: 0,
      byJob: {},
      done: false,
    };
    counts.sources[source.id] = c;
    const todo: { verdict: Verdict; sid: string; copy: Copy }[] = [];
    for (const copy of [...h.latest.values()].sort((a, b) =>
      cmp(normaliseId(a.record.sourceId), normaliseId(b.record.sourceId)),
    )) {
      const plan = affectedRows(copy.record);
      const sid = plan.advisory.source_id;
      if (typeof sid !== 'string') continue;
      const have = storedBy.get(sid);
      // The same test `packageWrites` makes, without reading ranges: nothing to send means `current`.
      if (
        packageWrites(copy.record, plan, { ...(have ? { advisory: have } : {}), ranges: [] }).length === 0
      ) {
        if (have) c.current++;
        continue;
      }
      const verdict: Verdict = have ? 'stale' : 'missing';
      c[verdict]++;
      const j = c.byJob[copy.origin] ?? { missing: 0, stale: 0 };
      c.byJob[copy.origin] = j;
      j[verdict]++;
      ids.push(`${sid}\t${copy.origin}\t${verdict}`);
      todo.push({ verdict, sid, copy });
    }

    if (dry) {
      for (const t of todo)
        c.units += packageCost(packageWrites(t.copy.record, affectedRows(t.copy.record), { ranges: [] }));
      ctx.log('counted', {
        source: source.id,
        jobs: jobs.size,
        missing: c.missing,
        stale: c.stale,
        units: c.units,
      });
      continue;
    }

    if (todo.length === 0) {
      // Nothing left: every record these jobs carried has its package rows. The markers go.
      for (const key of markers.get(source.id) ?? []) await ctx.api.deleteObject(key);
      c.done = true;
      delete state.sources[source.id];
      ctx.log('source', { source: source.id, missing: 0, stale: 0, current: c.current, done: true });
      continue;
    }
    // Write runs in a row that still found work for this source (`records` in its state entry). A record that never
    // becomes current, say a row the loader refuses, would keep the nightly job alive for good: say so loudly.
    const runs = state.sources[source.id] ?? {
      after: null,
      done: false,
      completedAt: null,
      records: 0,
      rows: 0,
      writes: 0,
    };
    runs.records++;
    state.sources[source.id] = runs;
    if (runs.records >= STUCK_RUNS)
      ctx.log('recovery not converging', {
        source: source.id,
        runs: runs.records,
        missing: c.missing,
        stale: c.stale,
        units: c.units,
      });
    if (stopped) continue;
    for (const t of todo) {
      if (now().getTime() - started >= limits.runBudgetMs) {
        stopped = true;
        break;
      }
      const have = storedBy.get(t.sid);
      const ranges: Row[] = [];
      if (have)
        for await (const r of ctx.api.allRows('affected', { source: source.id, sourceId: t.sid }))
          ranges.push(r);
      const rows = packageWrites(t.copy.record, affectedRows(t.copy.record), {
        ...(have ? { advisory: have } : {}),
        ranges,
      });
      const cost = packageCost(rows);
      if (cost > remaining) {
        stopped = true;
        break;
      }
      // Whole records per chunk, so a record's deletes and upserts load together. A record has at most 200 ranges
      // (the parsers' cap) and as many deletes, so it fits; one that did not would be split rather than fail the job.
      if (current.length + rows.length > MAX_ROWS_PER_CHUNK) flush();
      for (let i = 0; i < rows.length; i += MAX_ROWS_PER_CHUNK) {
        if (i > 0) flush();
        current.push(...rows.slice(i, i + MAX_ROWS_PER_CHUNK));
      }
      remaining -= cost;
      emitted += cost;
      c.units += cost;
      c.sent++;
    }
    runs.writes += c.units;
    ctx.log('source', {
      source: source.id,
      missing: c.missing,
      stale: c.stale,
      current: c.current,
      sent: c.sent,
      units: c.units,
      done: false,
    });
  }
  flush();

  // Markers of sources that carry no `affected` rows: their dropped rows (fix_refs) are the fix-commit backfills'.
  if (!dry) for (const key of ignored) await ctx.api.deleteObject(key);
  await ctx.api.putObject(`jobs/${job.id}/counts.json`, JSON.stringify(counts), 'application/json');
  await ctx.api.putObject(
    `jobs/${job.id}/recover-ids.tsv`,
    ids.length > 0 ? `${ids.join('\n')}\n` : '',
    'text/tab-separated-values',
  );
  if (!dry) state.writesToday += emitted;
  await writeInboxChunks(ctx.api, job.id, chunks, now);
  if (!dry) await ctx.api.putObject(RECOVER_STATE_KEY, JSON.stringify(state), 'application/json');
  ctx.log('state written', { chunks: chunks.length, units: emitted, dryRun: dry });
}
