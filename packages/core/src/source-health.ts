/**
 * Source health: one rule for /sources, /ops, the homepage count and the watchdog, so no page can call a source
 * "On" while it brings nothing in (17 Dec 2026: 55 shown, about 30 loading).
 *
 *   - `off`        ingest is off (licence `wait`, a KV override) or the source is link-only: nothing is stored.
 *   - `not-built`  ingest is allowed but the source has no pull config yet. It is never run.
 *   - `failing`    the latest run (or the E2B job it handed off) failed.
 *   - `behind`     no successful sync within the source's freshness target.
 *   - `live`       synced within its target.
 *
 * A successful sync is a run that ended `ok` or `unchanged`, or a completed `first-load` / `big-file` job: a run
 * that hands work to E2B ends `heavy`, and its data lands when the job completes, so the job is what counts.
 * Pure: callers read `runs` and `jobs` with SOURCE_HEALTH_QUERIES and pass the rows in.
 */
import { CADENCE_MS } from './cadence';
import { canIngest, type DisplayMode, displayMode, type LicenceStatus } from './licence';

export type SourceHealthState = 'live' | 'behind' | 'failing' | 'not-built' | 'off';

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

/** Sources fed through another source's records; they share its health. */
export const CARRIED_BY: Readonly<Record<string, string>> = {
  'cisa-vulnrichment': 'cve-list',
};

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
  /** Whether the source has a pull config (`SourceConfig.pull`). */
  built: boolean;
}

export interface HealthInput {
  /** Latest successful sync (run `ok`/`unchanged` or completed load job), ISO. */
  lastSuccess: string | null;
  /** The latest run: its status and error. */
  lastRun: { status: string; error: string | null; startedAt: string } | null;
  /** The latest `first-load` / `big-file` job for the source. */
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

  if (!canIngest(source.licence, input.ingestOverride))
    return out('off', 'ingest is off until written permission');
  if (displayMode(source.licence, input.displayOverride) === 'link')
    return out('off', 'link-only until written permission: nothing is stored');
  if (!source.built) return out('not-built', 'not built yet: the source has no pull config');

  const run = input.lastRun;
  const job = input.lastJob;
  // A run that handed off to E2B is judged by its job, when the job is at least as new as the run.
  const handedOff = run?.status === 'heavy' && job !== null && job.createdAt >= run.startedAt;
  if (handedOff && job && FAILED_JOB.has(job.status))
    return out('failing', `E2B job ${job.status}: ${job.error ?? 'no error recorded'}`);
  if (!handedOff && run?.status === 'failed')
    return out('failing', `last run failed: ${run.error ?? 'no error recorded'}`);

  if (lagMs === null) {
    if (handedOff && job && ACTIVE_JOB.has(job.status)) return out('behind', 'first load in progress');
    return out('behind', 'no successful sync yet');
  }
  if (lagMs > targetMs)
    return out(
      'behind',
      `last successful sync ${Math.round(lagMs / HOUR)} h ago (target ${Math.round(targetMs / HOUR)} h)`,
    );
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
 * Two reads over ti_control. In SQLite a bare column next to MAX() comes from the row holding the maximum, so
 * `status`/`error` belong to the latest run (or job).
 */
export const SOURCE_HEALTH_QUERIES = {
  runs: `SELECT source_id,
      (SELECT MAX(COALESCE(r2.finished_at, r2.started_at)) FROM runs r2
        WHERE r2.source_id = runs.source_id AND r2.status IN ('ok', 'unchanged')) AS last_success,
      status, error, MAX(started_at) AS started_at
    FROM runs GROUP BY source_id`,
  jobs: `SELECT source_id,
      (SELECT MAX(j2.finished_at) FROM jobs j2
        WHERE j2.source_id = jobs.source_id AND j2.status = 'complete' AND j2.kind IN ('first-load', 'big-file')) AS last_success,
      status, error, MAX(created_at) AS created_at
    FROM jobs WHERE source_id IS NOT NULL AND kind IN ('first-load', 'big-file') GROUP BY source_id`,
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

/** Live and coming counts for public copy. `coming` = not built yet or waiting for written permission. */
export function healthCounts(states: readonly SourceHealthState[]): {
  total: number;
  live: number;
  behind: number;
  failing: number;
  coming: number;
} {
  const n = (s: SourceHealthState) => states.filter((x) => x === s).length;
  return {
    total: states.length,
    live: n('live'),
    behind: n('behind'),
    failing: n('failing'),
    coming: n('not-built') + n('off'),
  };
}

/**
 * Health for every source in one pass: reads the joined inputs, applies KV overrides, and gives a carried source
 * (CARRIED_BY) the health of the source that carries it.
 */
export function healthForAll(
  sources: readonly HealthSource[],
  inputs: ReadonlyMap<string, Omit<HealthInput, 'ingestOverride' | 'displayOverride'>>,
  overrides: ReadonlyMap<string, { ingest?: boolean; display?: DisplayMode }>,
  now: Date,
): Map<string, SourceHealth & { lastSuccess: string | null }> {
  const byId = new Map(sources.map((s) => [s.id, s]));
  const empty = { lastSuccess: null, lastRun: null, lastJob: null };
  const out = new Map<string, SourceHealth & { lastSuccess: string | null }>();
  for (const s of sources) {
    const carrierId = CARRIED_BY[s.id];
    const carrier = carrierId ? byId.get(carrierId) : undefined;
    const o = overrides.get(s.id) ?? {};
    const input = inputs.get(carrier ? carrier.id : s.id) ?? empty;
    const source = carrier ? { ...s, built: carrier.built } : s;
    const h = sourceHealth(source, { ...input, ingestOverride: o.ingest, displayOverride: o.display }, now);
    out.set(s.id, {
      ...h,
      reason: carrier && h.state !== 'off' ? `through ${carrier.id}: ${h.reason}`.slice(0, 200) : h.reason,
      lastSuccess: input.lastSuccess,
    });
  }
  return out;
}
