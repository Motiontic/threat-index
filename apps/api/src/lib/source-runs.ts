/**
 * When each source last succeeded, and the status of its latest attempt, from both ways a source is loaded:
 * collector steps (`runs`) and E2B jobs (`jobs`, by `source_id`). A completed job is a success: its rows are
 * queued for the loader. Without the jobs, a source loaded only by a job (EPSS) or whose load is a heavy hand-off
 * would show "Never" however often it loads (SPEC epss-vulnrichment, part C).
 */

export interface SourceRunState {
  lastSuccess?: string;
  lastRunStatus?: string;
}

/** Job statuses as run statuses: `complete` reads as `ok`; queued and starting jobs are `running`. */
export function jobStatusAsRun(status: string): string {
  if (status === 'complete') return 'ok';
  if (status === 'queued' || status === 'starting') return 'running';
  return status;
}

const later = (a: string | null | undefined, b: string | null | undefined): string | undefined => {
  if (!a) return b ?? undefined;
  if (!b) return a;
  return a >= b ? a : b;
};

export interface RunRows {
  runSuccess: { source_id: string; last_success: string | null }[];
  runLatest: { source_id: string; status: string; started: string | null }[];
  jobSuccess: { source_id: string; last_success: string | null }[];
  jobLatest: { source_id: string; status: string; created: string | null }[];
}

/** Pure: merges the four query results. */
export function mergeRunState(rows: RunRows): Map<string, SourceRunState> {
  const out = new Map<string, SourceRunState>();
  const get = (id: string) => {
    let s = out.get(id);
    if (!s) {
      s = {};
      out.set(id, s);
    }
    return s;
  };
  for (const r of rows.runSuccess) {
    const v = later(get(r.source_id).lastSuccess, r.last_success);
    if (v) get(r.source_id).lastSuccess = v;
  }
  for (const r of rows.jobSuccess) {
    const v = later(get(r.source_id).lastSuccess, r.last_success);
    if (v) get(r.source_id).lastSuccess = v;
  }
  const runAt = new Map(rows.runLatest.map((r) => [r.source_id, r]));
  const jobAt = new Map(rows.jobLatest.map((r) => [r.source_id, r]));
  for (const id of new Set([...runAt.keys(), ...jobAt.keys()])) {
    const run = runAt.get(id);
    const job = jobAt.get(id);
    // A job started by a run is created just after it, so on a tie or later the job's status is the newer news.
    if (job && (!run || (job.created ?? '') >= (run.started ?? '')))
      get(id).lastRunStatus = jobStatusAsRun(job.status);
    else if (run) get(id).lastRunStatus = run.status;
  }
  return out;
}

/** One batch of four reads on ti_control. */
export async function readRunState(db: D1Database): Promise<Map<string, SourceRunState>> {
  const [runSuccess, runLatest, jobSuccess, jobLatest] = await db.batch([
    db.prepare(
      "SELECT source_id, MAX(finished_at) AS last_success FROM runs WHERE status IN ('ok','unchanged') GROUP BY source_id",
    ),
    // Bare columns with MAX() take the values of the row holding the maximum.
    db.prepare('SELECT source_id, status, MAX(started_at) AS started FROM runs GROUP BY source_id'),
    db.prepare(
      "SELECT source_id, MAX(finished_at) AS last_success FROM jobs WHERE status = 'complete' AND source_id IS NOT NULL GROUP BY source_id",
    ),
    db.prepare(
      'SELECT source_id, status, MAX(created_at) AS created FROM jobs WHERE source_id IS NOT NULL GROUP BY source_id',
    ),
  ]);
  return mergeRunState({
    runSuccess: (runSuccess?.results ?? []) as RunRows['runSuccess'],
    runLatest: (runLatest?.results ?? []) as RunRows['runLatest'],
    jobSuccess: (jobSuccess?.results ?? []) as RunRows['jobSuccess'],
    jobLatest: (jobLatest?.results ?? []) as RunRows['jobLatest'],
  });
}
