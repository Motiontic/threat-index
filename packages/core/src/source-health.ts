/**
 * Source health: one rule for /sources, /ops, the homepage count and the watchdog, so no page can call a source
 * "On" while it brings nothing in (17 Dec 2026: 55 shown, about 30 loading).
 *
 *   - `off`        the licence keeps it off (`wait`) or link-only until written permission: nothing is stored.
 *   - `paused`     the operator switched ingest off (KV override) for a source whose licence allows it.
 *   - `not-built`  ingest is allowed but the source has no pull config yet. It is never run.
 *   - `failing`    the latest run (or the E2B job it handed off) failed.
 *   - `behind`     no successful sync within the source's freshness target.
 *   - `live`       synced within its target.
 *   - `stored`     synced within its target, but no page shows its data yet (`storedOnly` in the registry). It
 *                  is not counted live: a homepage that says "live" means data a reader can see.
 *
 * A successful sync is a run that ended `ok` or `unchanged`, or a completed load job (LOAD_JOB_KINDS): a run that
 * hands work to E2B ends `heavy`, and its data lands when the job completes, so the job is what counts. EPSS has
 * no runs at all: its daily `epss-diff` job is its load.
 * Pure: callers read `runs` and `jobs` with SOURCE_HEALTH_QUERIES and pass the rows in.
 */
import { CADENCE_MS } from './cadence';
import { canIngest, type DisplayMode, displayMode, type LicenceStatus } from './licence';

export type SourceHealthState = 'live' | 'stored' | 'behind' | 'failing' | 'not-built' | 'off' | 'paused';

const HOUR = 3_600_000;

/**
 * How often each upstream publishes changes, from looking at the upstream (17 Dec 2026). Sources not listed
 * change no faster than their own cadence.
 */
export const UPSTREAM_CHANGES: Readonly<Record<string, string>> = {
  'cve-list': 'several times an hour (cvelistV5 commits)',
  nvd: 'several times an hour',
  osv: 'several times an hour',
  'github-advisory-db': 'several times an hour',
  'openssf-malicious-packages': 'several times an hour',
  'red-hat': 'several times an hour (changes.csv)',
  ubuntu: 'several times an hour (OSV Ubuntu list)',
  debian: 'several times a day',
  'nuclei-templates': 'several times a day',
  'poc-in-github': 'several times a day',
  'cisa-kev': 'a few times a week',
  jvn: 'daily',
  cwe: 'a few times a year (CWE List releases)',
};

/**
 * Job kinds whose completion is a sync of their `source_id`: the E2B hand-off loads, and `epss-diff`, EPSS's daily
 * load. Until 18 Dec 2026 `epss-diff` was missing, so EPSS showed "behind" (no success in 200 days) with its
 * 429,432 rows loaded that day.
 */
export const LOAD_JOB_KINDS = ['first-load', 'big-file', 'epss-diff'] as const;
/** LOAD_JOB_KINDS as an SQL list, for `kind IN (…)`. */
export const LOAD_JOB_KINDS_SQL = LOAD_JOB_KINDS.map((k) => `'${k}'`).join(', ');

/**
 * The longest a source may go without a successful sync. Sources whose upstream changes several times an hour
 * on a 3-hour cadence get 6 hours (one missed run). Everything else gets two of its own cycles.
 */
export function freshnessTargetMs(source: { id: string; cadence: keyof typeof CADENCE_MS }): number {
  const cycle = CADENCE_MS[source.cadence];
  if (source.cadence === '3h' || source.cadence === 'with-cve-list') return 6 * HOUR;
  return 2 * cycle;
}

export interface HealthSource {
  id: string;
  cadence: keyof typeof CADENCE_MS;
  licence: LicenceStatus;
  /** Whether the source has a pull config (`SourceConfig.pull`) or is loaded by its own job (`loadedBy`). */
  built: boolean;
  /** Its rows are stored but nothing shows them yet (`SourceConfig.storedOnly`). */
  storedOnly?: boolean;
}

/**
 * The health view of a registry entry. A source loaded only by its own daily job (EPSS: `loadedBy`) has no pull
 * config but is built: its completed jobs are its successes.
 */
export function healthSourceOf(s: {
  id: string;
  cadence: keyof typeof CADENCE_MS;
  licence: LicenceStatus;
  pull?: unknown;
  loadedBy?: unknown;
  storedOnly?: string;
}): HealthSource {
  return {
    id: s.id,
    cadence: s.cadence,
    licence: s.licence,
    built: Boolean(s.pull) || s.loadedBy !== undefined,
    ...(s.storedOnly ? { storedOnly: true } : {}),
  };
}

export interface HealthInput {
  /** Latest successful sync (run `ok`/`unchanged` or completed load job), ISO. */
  lastSuccess: string | null;
  /** The latest run: its status and error. */
  lastRun: { status: string; error: string | null; startedAt: string } | null;
  /** The latest load job (LOAD_JOB_KINDS) for the source. */
  lastJob: { status: string; error: string | null; createdAt: string } | null;
  ingestOverride?: boolean;
  displayOverride?: DisplayMode;
}

export interface SourceHealth {
  state: SourceHealthState;
  /** Plain words for /ops and the watchdog: why the state is what it is. Never more than 200 characters. */
  reason: string;
  targetMs: number;
  /** ms since the last successful sync, or null when there never was one. */
  lagMs: number | null;
}

const ACTIVE_JOB = new Set(['starting', 'running']);
const FAILED_JOB = new Set(['failed', 'timed_out']);

export function sourceHealth(source: HealthSource, input: HealthInput, now: Date): SourceHealth {
  const targetMs = freshnessTargetMs(source);
  const lagMs = input.lastSuccess ? Math.max(0, now.getTime() - Date.parse(input.lastSuccess)) : null;
  const out = (state: SourceHealthState, reason: string): SourceHealth => ({
    state,
    reason: reason.slice(0, 200),
    targetMs,
    lagMs,
  });

  const ingest = canIngest(source.licence, input.ingestOverride);
  const link = displayMode(source.licence, input.displayOverride) === 'link';
  if (!ingest || link) {
    // The licence alone keeps it off (it is "coming"), or the operator switched it off (it is paused).
    const byLicence = !canIngest(source.licence) || displayMode(source.licence) === 'link';
    if (!byLicence) return out('paused', 'switched off by the operator (KV override)');
    return out(
      'off',
      link
        ? 'link-only until written permission: nothing is stored'
        : 'ingest is off until written permission',
    );
  }
  if (!source.built) return out('not-built', 'not built yet: the source has no pull config');

  // The newer of the latest run and the latest load job decides: a run that hands off to E2B ends `heavy` and
  // its job carries the outcome; a job started outside a run (an ops first load) counts the same way.
  const run = input.lastRun;
  const job = input.lastJob;
  const jobNewer = job !== null && (run === null || job.createdAt >= run.startedAt);
  if (jobNewer && job && FAILED_JOB.has(job.status))
    return out('failing', `E2B job ${job.status}: ${job.error ?? 'no error recorded'}`);
  if (!jobNewer && run?.status === 'failed')
    return out('failing', `last run failed: ${run.error ?? 'no error recorded'}`);

  // A deferred latest run (paced by the GitHub budget, or held back by the planner) says so: a behind source is
  // waiting its turn, not silently stale.
  const deferred = !jobNewer && run?.status === 'deferred' ? `; latest run deferred: ${run.error ?? ''}` : '';
  if (lagMs === null) {
    if (jobNewer && job && ACTIVE_JOB.has(job.status)) return out('behind', 'first load in progress');
    return out('behind', `no successful sync in the last ${HEALTH_WINDOW_DAYS} days${deferred}`);
  }
  if (lagMs > targetMs)
    return out(
      'behind',
      `last successful sync ${Math.round(lagMs / HOUR)} h ago (target ${Math.round(targetMs / HOUR)} h)${deferred}`,
    );
  if (source.storedOnly) return out('stored', 'synced within its target; stored, but no page shows it yet');
  return out('live', 'synced within its target');
}

/** The row shapes SOURCE_HEALTH_QUERIES return. */
export interface HealthRunRow {
  source_id: string;
  last_success: string | null;
  status: string;
  error: string | null;
  started_at: string;
}
export interface HealthJobRow {
  source_id: string;
  last_success: string | null;
  status: string;
  error: string | null;
  created_at: string;
}

/**
 * How far back the health reads look. Neither `runs` nor `jobs` is pruned, so the reads are bounded by time:
 * 200 days covers the longest freshness target (quarterly, 182 days).
 */
export const HEALTH_WINDOW_DAYS = 200;

/** The `?1` bound for SOURCE_HEALTH_QUERIES. */
export function healthSince(now: Date): string {
  return new Date(now.getTime() - HEALTH_WINDOW_DAYS * 86_400_000).toISOString();
}

/**
 * Two reads over ti_control, each bound to `?1` = healthSince(now). In SQLite a bare column next to a single
 * MAX() comes from the row holding the maximum, so `status`/`error` belong to the latest run (or job); the last
 * success is a correlated subquery (on `runs_by_source` for runs) so the outer query keeps one aggregate.
 */
export const SOURCE_HEALTH_QUERIES = {
  runs: `SELECT source_id,
      (SELECT MAX(COALESCE(r2.finished_at, r2.started_at)) FROM runs r2
        WHERE r2.source_id = runs.source_id AND r2.started_at >= ?1
          AND r2.status IN ('ok', 'unchanged')) AS last_success,
      status, error, MAX(started_at) AS started_at
    FROM runs WHERE started_at >= ?1 GROUP BY source_id`,
  jobs: `SELECT source_id,
      (SELECT MAX(j2.finished_at) FROM jobs j2
        WHERE j2.source_id = jobs.source_id AND j2.created_at >= ?1 AND j2.status = 'complete'
          AND j2.kind IN (${LOAD_JOB_KINDS_SQL})) AS last_success,
      status, error, MAX(created_at) AS created_at
    FROM jobs WHERE created_at >= ?1 AND source_id IS NOT NULL AND kind IN (${LOAD_JOB_KINDS_SQL})
    GROUP BY source_id`,
} as const;

const later = (a: string | null | undefined, b: string | null | undefined): string | null =>
  !a ? (b ?? null) : !b ? a : a > b ? a : b;

/** Joins the two query results into per-source inputs (overrides are added by the caller). */
export function healthInputs(
  runs: readonly HealthRunRow[],
  jobs: readonly HealthJobRow[],
): Map<string, Omit<HealthInput, 'ingestOverride' | 'displayOverride'>> {
  const out = new Map<string, Omit<HealthInput, 'ingestOverride' | 'displayOverride'>>();
  const empty = () => ({ lastSuccess: null, lastRun: null, lastJob: null });
  for (const r of runs) {
    const e = out.get(r.source_id) ?? empty();
    e.lastSuccess = later(e.lastSuccess, r.last_success);
    e.lastRun = { status: r.status, error: r.error, startedAt: r.started_at };
    out.set(r.source_id, e);
  }
  for (const j of jobs) {
    const e = out.get(j.source_id) ?? empty();
    e.lastSuccess = later(e.lastSuccess, j.last_success);
    e.lastJob = { status: j.status, error: j.error, createdAt: j.created_at };
    out.set(j.source_id, e);
  }
  return out;
}

/**
 * Counts for public copy. `coming` = not built yet or waiting for written permission; a source the operator
 * paused is neither live nor coming, and neither is one whose data is stored but shown nowhere (`stored`).
 */
export function healthCounts(states: readonly SourceHealthState[]): {
  total: number;
  live: number;
  stored: number;
  behind: number;
  failing: number;
  paused: number;
  coming: number;
} {
  const n = (s: SourceHealthState) => states.filter((x) => x === s).length;
  return {
    total: states.length,
    live: n('live'),
    stored: n('stored'),
    behind: n('behind'),
    failing: n('failing'),
    paused: n('paused'),
    coming: n('not-built') + n('off'),
  };
}

/**
 * Health for every source in one pass: reads the joined inputs and applies KV overrides. Each source has its own
 * health. (Until 18 Dec 2026 CISA Vulnrichment took CVE List's through a `CARRIED_BY` map; since #89 gave it its own
 * git pull and jobs, that showed CVE List's failure in place of Vulnrichment's own completed load.)
 */
export function healthForAll(
  sources: readonly HealthSource[],
  inputs: ReadonlyMap<string, Omit<HealthInput, 'ingestOverride' | 'displayOverride'>>,
  overrides: ReadonlyMap<string, { ingest?: boolean; display?: DisplayMode }>,
  now: Date,
): Map<string, SourceHealth & { lastSuccess: string | null }> {
  const empty = { lastSuccess: null, lastRun: null, lastJob: null };
  const out = new Map<string, SourceHealth & { lastSuccess: string | null }>();
  for (const s of sources) {
    const o = overrides.get(s.id) ?? {};
    const input = inputs.get(s.id) ?? empty;
    const h = sourceHealth(s, { ...input, ingestOverride: o.ingest, displayOverride: o.display }, now);
    out.set(s.id, { ...h, lastSuccess: input.lastSuccess });
  }
  return out;
}
