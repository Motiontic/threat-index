import { CADENCE_MS } from '@ti/core/cadence';
import { canIngest } from '@ti/core/licence';
import { readSourceSettings } from '@ti/core/settings';
import type { Cursor } from '@ti/core/types';
import { SOURCES, type SourceConfig } from '@ti/sources/registry';
import type { Env, JobMessage } from './env';

/** The cron that plans daily sources. isDue counts daily slots from its time of day. */
export const DAILY_CRON = '45 14 * * *';

export const CADENCE_BY_CRON: Record<string, SourceConfig['cadence'][]> = {
  '0 */3 * * *': ['3h', 'with-cve-list'],
  [DAILY_CRON]: ['daily'],
  '30 2 * * *': [], // plans no source: the nightly fold and search index start from daily-jobs.ts
  '0 5 * * 1': ['weekly', 'monthly', 'quarterly'],
  '20 * * * *': [], // fix commit reachability (fix-reach.ts); also continues paused git runs (CONTINUE_CRON)
};

/**
 * The hourly cron that also continues a paused run, instead of waiting for the source's next cadence tick:
 * - a git source whose saved cursor is mid-range (its last run used its share of the GitHub hour, github-deferred,
 *   or hit the step limit) goes on from that cursor. On 18 Dec 2026 OpenSSF's backlog took the whole hour 00 cap;
 *   with GITHUB_SOURCE_HOURLY_SHARE it now takes at most 1,000 an hour and resumes the next hour from where it stopped.
 * - any other source whose latest run stopped at the GitHub hour (isGithubDeferredRun) while its first pass is not
 *   finished goes on from its saved cursor. On 18 Dec 2026 github-repo-advisories (daily) stopped at repo 166 of 225
 *   at 12:30 UTC, and `isDue` kept it waiting for the next day's 14:45 tick. The step runs under the same GitHub
 *   guard and per-source share.
 */
export const CONTINUE_CRON = '20 * * * *';

/** A git cursor saved in the middle of a range ({base, head, done, ...}), not a settled commit SHA. */
export function isMidCursor(c: { kind: string; value: string | null } | undefined): boolean {
  return c?.kind === 'commit' && (c.value ?? '').startsWith('{');
}

export { CADENCE_MS };

/** The cron whose ticks also start sources that have never had a successful run, whatever their cadence. */
export const FIRST_RUN_CRON = '0 */3 * * *';

/**
 * Most heavy sources without a success that one tick starts, on any cron. Heavy sources go to E2B jobs and ti-api allows
 * MAX_ACTIVE_JOBS (5) active jobs, two of them kept for deep queries, so 2 per tick leaves room: a new
 * environment starts its ~25 heavy sources within two days of ticks at most, while the others run at once.
 */
export const FIRST_RUN_HEAVY_PER_TICK = 2;

/**
 * A source whose first load goes to an E2B job: `heavy`, the `heavy` pattern, a git archive load, or a `since` source
 * with a `firstLoad` feed (cpe-dictionary).
 */
export function isHeavySource(s: SourceConfig): boolean {
  return (
    s.heavy === true ||
    s.pattern === 'heavy' ||
    s.pattern === 'git' ||
    (s.pattern === 'since' && s.pull?.since?.firstLoad !== undefined)
  );
}

/**
 * A run the step ended at the GitHub hour (the cap or the source's share): `deferred` before any progress, `ok` after,
 * with a `github-deferred: ...` error. Not plan()'s `deferred` row for a source held back by the first-run heavy cap
 * (HELD_REASON): that source has not started at all.
 */
export function isGithubDeferredRun(run: { status: string; error?: string | null } | undefined): boolean {
  return (
    (run?.status === 'ok' || run?.status === 'deferred') && (run.error ?? '').startsWith('github-deferred')
  );
}

/**
 * Sources that have finished a pass: a run that ended unchanged, or ok without stopping short (step limit,
 * github-deferred), or a completed first-load or big-file job. The same test as the step's `firstPass`.
 */
const PASS_DONE_SQL = `SELECT DISTINCT source_id FROM runs
  WHERE source_id IN (SELECT value FROM json_each(?1)) AND (status = 'unchanged'
    OR (status = 'ok' AND (error IS NULL OR (error NOT LIKE 'step limit reached%' AND error NOT LIKE 'github-deferred%'))))
  UNION SELECT source_id FROM jobs WHERE source_id IN (SELECT value FROM json_each(?1)) AND status = 'complete'
    AND kind IN ('first-load', 'big-file')`;

/** Cron ticks drift a little; without this slack a 3-hourly source would run on every other tick. */
export const DUE_SLACK_MS = 30 * 60_000;

const DAY_MS = 86_400_000;
const [dailyMinute, dailyHour] = DAILY_CRON.split(' ').map(Number) as [number, number];
/** DAILY_CRON's time of day, in ms after 00:00 UTC (14:45). */
export const DAILY_SLOT_OFFSET_MS = (dailyHour * 60 + dailyMinute) * 60_000;

/**
 * The start of the daily slot holding `t`: the latest DAILY_CRON time at or before it. A run started from the 14:45
 * tick, or by a continue run up to 14:44 the next day, belongs to that day's slot.
 */
export function dailySlotStart(t: number): number {
  return Math.floor((t - DAILY_SLOT_OFFSET_MS) / DAY_MS) * DAY_MS + DAILY_SLOT_OFFSET_MS;
}

/**
 * True with no success yet, or once a cadence (less the slack) has passed since the last one. `lastSuccess` is the
 * start of the latest successful run.
 *
 * A daily source is also due once its last success started in an earlier daily slot than this tick (`at` plus the
 * slack, for drift). Its run can start well after the tick: a continue run (CONTINUE_CRON) goes on with a pass
 * paused at the GitHub hour. On 18 Dec 2026 github-repo-advisories' continue run started 19:20 UTC, and at the
 * 19 Dec 14:45 tick only ~19.4 h had passed, under the 23.5 h the cadence rule asks, so it skipped a day.
 * Any daily source whose last run started after ~15:15 UTC ran every other day. A second tick in the same slot
 * (a retried cron) still finds it not due. A run still running is not started twice: planSources skips it first.
 */
export function isDue(cadence: SourceConfig['cadence'], lastSuccess: Date | null, at: Date): boolean {
  if (!lastSuccess) return true;
  if (at.getTime() - lastSuccess.getTime() >= CADENCE_MS[cadence] - DUE_SLACK_MS) return true;
  return (
    cadence === 'daily' && dailySlotStart(lastSuccess.getTime()) < dailySlotStart(at.getTime() + DUE_SLACK_MS)
  );
}

export interface DueSource {
  source: SourceConfig;
  from: Cursor | null;
}

interface LatestRun {
  source_id: string;
  status: string;
  started_at: string;
  error: string | null;
}
interface LastSuccess {
  source_id: string;
  started_at: string;
}
interface CursorRow {
  source_id: string;
  kind: Cursor['kind'];
  value: string;
  etag: string | null;
}

/**
 * The sources this cron tick should run: the cron's cadence, licence and KV override allow ingest, the
 * last success is old enough, and no recent run still holds the source's cursor.
 */
export async function dueSources(
  env: Pick<Env, 'DB_CONTROL' | 'SETTINGS'>,
  cron: string,
  at: Date,
): Promise<DueSource[]> {
  return (await planSources(env, cron, at)).due;
}

export interface PlannedSources {
  /** Start now. */
  due: DueSource[];
  /** Due, but held back this tick by FIRST_RUN_HEAVY_PER_TICK: plan() records a `deferred` run for each. */
  held: SourceConfig[];
}

/** Why plan() did not start a held source: the error of its `deferred` run row. */
export const HELD_REASON = `deferred: not started this tick; at most ${FIRST_RUN_HEAVY_PER_TICK} heavy sources without a success start per tick (E2B job slots); waits for the next tick`;

/** dueSources, plus the due sources this tick holds back. */
export async function planSources(
  env: Pick<Env, 'DB_CONTROL' | 'SETTINGS'>,
  cron: string,
  at: Date,
): Promise<PlannedSources> {
  const cadences = CADENCE_BY_CRON[cron] ?? [];
  const firstRunTick = cron === FIRST_RUN_CRON;
  const continueTick = cron === CONTINUE_CRON;
  // On the 3-hourly tick a source that can be fetched (it has a pull config) is also a candidate whatever
  // its cadence; the success check below keeps it out once it has had a first success.
  // A source loaded by a daily job never gets a step: it would only be skipped.
  const candidates = SOURCES.filter(
    (s) =>
      s.loadedBy === undefined &&
      (cadences.includes(s.cadence) ||
        (firstRunTick && s.pull !== undefined) ||
        (continueTick && s.pull !== undefined)),
  );
  if (candidates.length === 0) return { due: [], held: [] };

  const overrides = await readSourceSettings(
    env.SETTINGS,
    candidates.map((s) => s.id),
  );
  const allowed = candidates.filter((s) => canIngest(s.licence, overrides.get(s.id)?.ingest));
  if (allowed.length === 0) return { due: [], held: [] };

  // A run older than twice the longest cadence here can't change an answer: it is overdue either way.
  const window = 2 * Math.max(...allowed.map((s) => CADENCE_MS[s.cadence]));
  const since = new Date(at.getTime() - window).toISOString();
  const db = env.DB_CONTROL;
  // Only the continue tick asks which sources have finished a pass, and only for its non-git candidates.
  const passIds = continueTick ? allowed.filter((s) => s.pattern !== 'git').map((s) => s.id) : [];
  const [latestRes, successRes, cursorRes, passRes] = await db.batch([
    db
      .prepare(
        'SELECT source_id, status, error, MAX(started_at) AS started_at FROM runs WHERE started_at >= ?1 GROUP BY source_id',
      )
      .bind(since),
    db
      // All time, not the window: a source whose last success fell out of the window is not a never-run source.
      // On 18 Dec 2026 vcdb (daily, last success 15 Dec, failed 16 and 17 Dec) read as never run on the daily tick
      // (window 2 days), so it joined the first-run heavy cap and was dropped with no run row.
      .prepare(
        `SELECT source_id, MAX(started_at) AS started_at FROM runs
         WHERE status IN ('ok', 'unchanged', 'heavy') GROUP BY source_id`,
      ),
    db.prepare('SELECT source_id, kind, value, etag FROM cursors'),
    db.prepare(PASS_DONE_SQL).bind(JSON.stringify(passIds)),
  ]);
  const passDone = new Set(((passRes?.results ?? []) as { source_id: string }[]).map((r) => r.source_id));
  const latest = new Map(((latestRes?.results ?? []) as LatestRun[]).map((r) => [r.source_id, r]));
  const success = new Map(
    ((successRes?.results ?? []) as LastSuccess[]).map((r) => [r.source_id, r.started_at]),
  );
  const cursors = new Map(((cursorRes?.results ?? []) as CursorRow[]).map((r) => [r.source_id, r]));

  const due: DueSource[] = [];
  const firstRunHeavy: SourceConfig[] = [];
  for (const source of allowed) {
    const inCadence = cadences.includes(source.cadence);
    const run = latest.get(source.id);
    if (run?.status === 'running') {
      const age = at.getTime() - Date.parse(run.started_at);
      // two runs must never share a cursor; a stuck first run of a slow-cadence source must not block it for months
      const hold = 2 * CADENCE_MS[inCadence ? source.cadence : '3h'];
      if (age < hold) continue;
    }
    const last = success.get(source.id);
    const c = cursors.get(source.id);
    if (continueTick && !inCadence) {
      // Only a paused run goes on here, with a success behind it (a first load stays on FIRST_RUN_CRON). A failed
      // run waits for its cadence tick, so a broken source is not retried every hour.
      if (!last || run?.status === 'failed') continue;
      if (source.pattern === 'git') {
        if (!isMidCursor(c)) continue; // a git run paused mid-range
      } else if (!c || isHeavySource(source) || passDone.has(source.id) || !isGithubDeferredRun(run)) {
        // Any other source: its first pass stopped at the GitHub hour and has a cursor to go on from. plan()'s
        // HELD_REASON row is not github-deferred, and a held source is heavy with no success, so it never gets here.
        continue;
      }
    } else {
      if (!inCadence && last) continue; // off-cadence candidates are only here for a first run
      if (!isDue(source.cadence, last ? new Date(last) : null, at)) continue;
      if (!last && isHeavySource(source)) firstRunHeavy.push(source);
    }
    const from: Cursor | null = c
      ? { kind: c.kind, value: c.value ?? '', ...(c.etag === null ? {} : { etag: c.etag }) }
      : null;
    due.push({ source, from });
  }
  // Cap every heavy source that has not yet succeeded, on every cron and whether or not an earlier attempt
  // failed: each start is an E2B job and ti-api allows MAX_ACTIVE_JOBS. Never-attempted sources go first,
  // then the least recently attempted, so a source that keeps failing cannot starve the others.
  const attempted = (id: string) => (latest.has(id) ? Date.parse(latest.get(id)?.started_at ?? '') : -1);
  const keep = new Set(
    [...firstRunHeavy]
      .sort((x, y) => attempted(x.id) - attempted(y.id))
      .slice(0, FIRST_RUN_HEAVY_PER_TICK)
      .map((x) => x.id),
  );
  const capped = new Set(firstRunHeavy.map((x) => x.id));
  return {
    due: due.filter(({ source }) => !capped.has(source.id) || keep.has(source.id)),
    held: firstRunHeavy.filter((x) => !keep.has(x.id)),
  };
}

/**
 * Queues one step-0 job per due source, records a `deferred` run for each due source held back (so /v1/sources and
 * /ops show why it did not run instead of a silently stale source), then tells ti-notify when the 3-hourly run has
 * been queued.
 */
export async function plan(event: ScheduledController, env: Env, deps: { newId(): string }): Promise<void> {
  const at = new Date(event.scheduledTime);
  const { due, held } = await planSources(env, event.cron, at);
  const messages = due.map(({ source, from }) => ({
    body: { sourceId: source.id, runId: deps.newId(), step: 0, from } satisfies JobMessage,
  }));
  for (let i = 0; i < messages.length; i += 100) {
    await env.JOBS.sendBatch(messages.slice(i, i + 100));
  }
  if (held.length > 0) {
    const iso = at.toISOString();
    const db = env.DB_CONTROL;
    await db.batch(
      held.map((source) =>
        db
          .prepare(
            `INSERT INTO runs (id, source_id, started_at, finished_at, status, error)
             VALUES (?1, ?2, ?3, ?3, 'deferred', ?4)`,
          )
          .bind(deps.newId(), source.id, iso, HELD_REASON),
      ),
    );
  }
  if (event.cron === '0 */3 * * *') await env.NOTIFY.send({ kind: 'run-finished', at: Date.now() });
}
