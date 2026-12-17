import { D1_DAILY_WRITE_LIMIT, EMAIL_DAILY_CAP, utcDay } from '@ti/core/budget';
import { githubUsage } from '@ti/core/github-budget';
import { canIngest } from '@ti/core/licence';
import type { OpsReport } from '@ti/core/ops';
import { readSourceSettings } from '@ti/core/settings';
import {
  type HealthJobRow,
  type HealthRunRow,
  healthForAll,
  healthInputs,
  healthSince,
  SOURCE_HEALTH_QUERIES,
} from '@ti/core/source-health';
import { SOURCES } from '@ti/sources/registry';
import type { Bindings } from './env';
import { jobDecidesStatus, jobStatusAsRun } from './source-runs';

export type OpsEnv = Pick<Bindings, 'DB_CONTROL' | 'DB_USERS' | 'SETTINGS' | 'LOAD' | 'JOBS' | 'JOBS_DLQ'>;

const DAY_MS = 86_400_000;
const QUEUE_TIMEOUT_MS = 1000;
const LIST_LIMIT = 20;

interface SourceRow {
  source_id: string;
  last_success: string | null;
  last_started: string | null;
  failed: number;
  dead: number;
}

async function queueStats(
  name: OpsReport['queues'][number]['name'],
  queue: { metrics(): Promise<{ backlogCount: number; oldestMessageTimestamp?: Date }> } | undefined,
): Promise<OpsReport['queues'][number]> {
  const none = { name, backlog: null, oldest: null };
  if (!queue || typeof queue.metrics !== 'function') return none;
  try {
    const m = await Promise.race([
      queue.metrics(),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('timeout')), QUEUE_TIMEOUT_MS)),
    ]);
    return {
      name,
      backlog: m.backlogCount,
      oldest: m.oldestMessageTimestamp ? new Date(m.oldestMessageTimestamp).toISOString() : null,
    };
  } catch {
    return none;
  }
}

export async function buildOpsReport(env: OpsEnv, now: Date): Promise<OpsReport> {
  const day = utcDay(now);
  const since = new Date(now.getTime() - 7 * DAY_MS).toISOString();
  const db = env.DB_CONTROL;
  const [perSource, latest, budgetRes, byStatus, recent, dead, jobsDone, jobsLatest, healthRuns, healthJobs] =
    await db.batch([
      db
        .prepare(
          `SELECT source_id,
           MAX(CASE WHEN status IN ('ok','unchanged','heavy') THEN started_at END) AS last_success,
           SUM(CASE WHEN started_at >= ?1 AND status IN ('failed','timed_out') THEN 1 ELSE 0 END) AS failed,
           SUM(CASE WHEN started_at >= ?1 AND error LIKE 'dead-lettered%' THEN 1 ELSE 0 END) AS dead
         FROM runs GROUP BY source_id`,
        )
        .bind(since),
      db.prepare(
        'SELECT source_id, status, error, MAX(started_at) AS started_at FROM runs GROUP BY source_id',
      ),
      db.prepare('SELECT d1_writes, queue_ops, r2_class_a FROM budget WHERE day = ?1').bind(day),
      db.prepare('SELECT status, COUNT(*) AS n FROM jobs WHERE created_at >= ?1 GROUP BY status').bind(since),
      db.prepare(
        `SELECT id, kind, status, source_id, created_at, finished_at, error FROM jobs
         ORDER BY created_at DESC LIMIT ${LIST_LIMIT}`,
      ),
      db.prepare(
        `SELECT id, source_id, finished_at, error FROM runs WHERE error LIKE 'dead-lettered%'
         ORDER BY COALESCE(finished_at, started_at) DESC LIMIT ${LIST_LIMIT}`,
      ),
      // A completed job is a success too (EPSS is loaded only by its daily job; see lib/source-runs.ts).
      db.prepare(
        "SELECT source_id, MAX(finished_at) AS done FROM jobs WHERE status = 'complete' AND source_id IS NOT NULL GROUP BY source_id",
      ),
      // The latest job per source; a newer job than the latest run is the last attempt. Bare columns with MAX()
      // take the values of the row holding the maximum.
      db.prepare(
        'SELECT source_id, status, error, MAX(created_at) AS created FROM jobs WHERE source_id IS NOT NULL GROUP BY source_id',
      ),
      db.prepare(SOURCE_HEALTH_QUERIES.runs).bind(healthSince(now)),
      db.prepare(SOURCE_HEALTH_QUERIES.jobs).bind(healthSince(now)),
    ]);
  const emailRow = await env.DB_USERS.prepare('SELECT sent FROM email_log WHERE day = ?1')
    .bind(day)
    .first<{ sent: number }>();
  const [overrides, jobsQ, dlqQ, loadQ, github] = await Promise.all([
    readSourceSettings(
      env.SETTINGS,
      SOURCES.map((s) => s.id),
    ).catch(() => new Map()),
    queueStats('ti-jobs', env.JOBS),
    queueStats('ti-jobs-dlq', env.JOBS_DLQ),
    queueStats('ti-load', env.LOAD),
    // A missing or failing GitHub meter never takes /ops down with it.
    githubUsage(db, now).catch(() => null),
  ]);

  const stats = new Map(((perSource?.results ?? []) as unknown as SourceRow[]).map((r) => [r.source_id, r]));
  const lastRuns = new Map(
    (
      (latest?.results ?? []) as unknown as {
        source_id: string;
        status: string;
        error: string | null;
        started_at: string;
      }[]
    ).map((r) => [r.source_id, r]),
  );
  const jobDone = new Map(
    ((jobsDone?.results ?? []) as unknown as { source_id: string; done: string | null }[]).map((r) => [
      r.source_id,
      r.done,
    ]),
  );
  const jobLast = new Map(
    (
      (jobsLatest?.results ?? []) as unknown as {
        source_id: string;
        status: string;
        error: string | null;
        created: string;
      }[]
    ).map((r) => [r.source_id, r]),
  );
  const health = healthForAll(
    SOURCES.map((s) => ({ id: s.id, cadence: s.cadence, licence: s.licence, built: Boolean(s.pull) })),
    healthInputs(
      (healthRuns?.results ?? []) as unknown as HealthRunRow[],
      (healthJobs?.results ?? []) as unknown as HealthJobRow[],
    ),
    overrides,
    now,
  );
  const sources: OpsReport['sources'] = SOURCES.map((s) => {
    const st = stats.get(s.id);
    const job = jobLast.get(s.id);
    const fromRun = lastRuns.get(s.id);
    // Same rule as /v1/sources (lib/source-runs.ts): a job is the last attempt only for a source loaded by its own
    // daily job, or one with no run at all. A run that handed off to a job keeps its own status.
    const run =
      job && (!fromRun || (jobDecidesStatus(s.id) && job.created >= fromRun.started_at))
        ? { status: jobStatusAsRun(job.status), error: job.error, started_at: job.created }
        : fromRun;
    const ingest = canIngest(s.licence, overrides.get(s.id)?.ingest);
    const fromRuns = st?.last_success ?? null;
    const fromJobs = jobDone.get(s.id) ?? null;
    // ISO strings: the later one sorts last.
    const lastSuccess =
      [fromRuns, fromJobs]
        .filter((v): v is string => Boolean(v))
        .sort()
        .at(-1) ?? null;
    // Late is the health rule's: behind its freshness target, or failing.
    const h = health.get(s.id);
    const late = h?.state === 'behind' || h?.state === 'failing';
    return {
      id: s.id,
      cadence: s.cadence,
      ingest,
      lastSuccess,
      lastRun: run
        ? { status: run.status, startedAt: run.started_at, reason: run.error?.slice(0, 200) ?? null }
        : null,
      failed7d: st?.failed ?? 0,
      deadLettered7d: st?.dead ?? 0,
      late,
      ...(h
        ? {
            health: h.state,
            healthReason: h.reason,
            freshnessTargetHours: Math.round(h.targetMs / 3_600_000),
            lagHours: h.lagMs === null ? null : Math.round((h.lagMs / 3_600_000) * 10) / 10,
          }
        : {}),
    };
  });

  const b = (budgetRes?.results?.[0] ?? {}) as {
    d1_writes?: number;
    queue_ops?: number;
    r2_class_a?: number;
  };
  const counts: Record<string, number> = {};
  for (const r of (byStatus?.results ?? []) as unknown as { status: string; n: number }[])
    counts[r.status] = r.n;
  type JobRow = {
    id: string;
    kind: string;
    status: string;
    source_id: string | null;
    created_at: string;
    finished_at: string | null;
    error: string | null;
  };
  return {
    generatedAt: now.toISOString(),
    sources,
    budget: {
      day,
      d1Writes: b.d1_writes ?? 0,
      d1Limit: D1_DAILY_WRITE_LIMIT,
      emailsSent: emailRow?.sent ?? 0,
      emailCap: EMAIL_DAILY_CAP,
      queueOps: b.queue_ops ?? 0,
      r2ClassA: b.r2_class_a ?? 0,
    },
    github,
    queues: [jobsQ, dlqQ, loadQ],
    jobs: {
      byStatus: counts,
      recent: ((recent?.results ?? []) as unknown as JobRow[]).map((j) => ({
        id: j.id,
        kind: j.kind,
        status: j.status,
        // For deep-query this column holds the user id.
        sourceId: j.kind === 'deep-query' ? null : j.source_id,
        createdAt: j.created_at,
        finishedAt: j.finished_at,
        error: j.error === null ? null : j.error.slice(0, 200),
      })),
    },
    deadLetters: (
      (dead?.results ?? []) as unknown as {
        id: string;
        source_id: string;
        finished_at: string | null;
        error: string;
      }[]
    ).map((r) => ({
      runId: r.id,
      sourceId: r.source_id,
      finishedAt: r.finished_at,
      error: r.error.slice(0, 200),
    })),
  };
}
