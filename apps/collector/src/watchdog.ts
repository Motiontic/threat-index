import { EmailMessage } from 'cloudflare:email';
import { D1_DAILY_WRITE_LIMIT, EMAIL_DAILY_CAP, utcDay } from '@ti/core/budget';
import { githubUsage, pruneGithubSourceBudget } from '@ti/core/github-budget';
import { canIngest } from '@ti/core/licence';
import { jobPrefix } from '@ti/core/r2-keys';
import { pruneRateBudget } from '@ti/core/rate-budget';
import { readSourceSettings, UNKNOWN_FIELDS_PREFIX } from '@ti/core/settings';
import {
  type HealthJobRow,
  type HealthRunRow,
  healthForAll,
  healthInputs,
  healthSince,
  healthSourceOf,
  LOAD_JOB_KINDS_SQL,
  SOURCE_HEALTH_QUERIES,
} from '@ti/core/source-health';
import { SOURCES } from '@ti/sources/registry';
import type { Env } from './env';
import { CADENCE_MS } from './planner';
import { buildRawEmail, type Finding, formatReport } from './report';

export interface WatchdogDeps {
  now(): Date;
  newId(): string;
  log(msg: string, extra?: Record<string, unknown>): void;
}

const DAY = 86_400_000;
const STALE_JOB_MS = 60 * 60_000;
const MAX_ROWS = 1000;
const CADENCE_DROP_CHECKED = new Set(['3h', 'daily']);
const ADDRESS = /^[^\s@<>"]+@[^\s@<>"]+$/;

/**
 * The daily health check (§5): looks for the findings below, emails the report (also when it is clear, as a
 * heartbeat) and returns the findings. The report only goes out when OPS_EMAIL, OPS_EMAIL_TO and
 * OPS_EMAIL_FROM are all set; otherwise the counts are logged and the email is skipped.
 */
export async function runWatchdog(env: Env, deps: WatchdogDeps): Promise<Finding[]> {
  const now = deps.now();
  const findings = [
    ...(await missedTargets(env, now)),
    ...(await lateSources(env, now)),
    ...(await droppedSources(env, now)),
    ...(await unknownFields(env, now)),
    ...(await budgetUse(env, now)),
    ...(await githubUse(env, now)),
    ...(await failedRuns(env, now)),
    ...(await stuckJobs(env, now)),
    ...(await skippedDocuments(env, now)),
  ];
  await sendReport(env, findings, deps);
  return findings;
}

const HOUR_MS = 3_600_000;

/**
 * Sources that are `failing` or `behind` their freshness target (packages/core/src/source-health.ts): the same
 * rule /sources and /ops show. Not-built, off and paused sources are not listed here.
 */
async function missedTargets(env: Env, now: Date): Promise<Finding[]> {
  const ids = SOURCES.map((s) => s.id);
  const [overrides, runs, jobs] = await Promise.all([
    readSourceSettings(env.SETTINGS, ids),
    env.DB_CONTROL.prepare(SOURCE_HEALTH_QUERIES.runs).bind(healthSince(now)).all<HealthRunRow>(),
    env.DB_CONTROL.prepare(SOURCE_HEALTH_QUERIES.jobs).bind(healthSince(now)).all<HealthJobRow>(),
  ]);
  const health = healthForAll(
    SOURCES.map(healthSourceOf),
    healthInputs(runs.results, jobs.results),
    overrides,
    now,
  );
  const out: Finding[] = [];
  for (const s of SOURCES) {
    const h = health.get(s.id);
    if (!h || (h.state !== 'failing' && h.state !== 'behind')) continue;
    const lag = h.lagMs === null ? 'never synced' : `last sync ${Math.round(h.lagMs / HOUR_MS)} h ago`;
    out.push({
      kind: 'freshness',
      subject: s.id,
      detail: `${h.state}: ${lag}, target ${Math.round(h.targetMs / HOUR_MS)} h. ${h.reason}`,
    });
  }
  return out;
}

async function lateSources(env: Env, now: Date): Promise<Finding[]> {
  const overrides = await readSourceSettings(
    env.SETTINGS,
    SOURCES.map((s) => s.id),
  );
  const res = await env.DB_CONTROL.prepare(
    // A run that hands off to E2B ends `heavy`; the work succeeded only when its load job completed.
    `SELECT source_id, MAX(ok_at) AS last_success, MIN(at) AS first_run FROM (
       SELECT source_id, CASE WHEN status IN ('ok', 'unchanged') THEN started_at END AS ok_at, started_at AS at
         FROM runs
       UNION ALL
       SELECT source_id, CASE WHEN status = 'complete' THEN finished_at END, created_at
         FROM jobs WHERE source_id IS NOT NULL AND kind IN (${LOAD_JOB_KINDS_SQL})
     ) GROUP BY source_id`,
  ).all<{ source_id: string; last_success: string | null; first_run: string }>();
  const rows = new Map(res.results.map((r) => [r.source_id, r]));
  const out: Finding[] = [];
  for (const s of SOURCES) {
    if (!canIngest(s.licence, overrides.get(s.id)?.ingest)) continue;
    const limit = 2 * CADENCE_MS[s.cadence];
    const r = rows.get(s.id);
    if (!r) {
      out.push({ kind: 'late', subject: s.id, detail: 'never run' });
    } else if (r.last_success) {
      if (now.getTime() - Date.parse(r.last_success) > limit) {
        out.push({ kind: 'late', subject: s.id, detail: `no success since ${r.last_success}` });
      }
    } else if (now.getTime() - Date.parse(r.first_run) > limit) {
      out.push({ kind: 'late', subject: s.id, detail: `no success since its first run at ${r.first_run}` });
    }
  }
  return out;
}

async function droppedSources(env: Env, now: Date): Promise<Finding[]> {
  const mid = new Date(now.getTime() - 7 * DAY).toISOString();
  const start = new Date(now.getTime() - 14 * DAY).toISOString();
  const res = await env.DB_CONTROL.prepare(
    `SELECT source_id,
       SUM(CASE WHEN started_at >= ?1 THEN found ELSE 0 END) AS recent,
       SUM(CASE WHEN started_at < ?1 THEN found ELSE 0 END) AS before
     FROM runs WHERE started_at >= ?2 GROUP BY source_id`,
  )
    .bind(mid, start)
    .all<{ source_id: string; recent: number; before: number }>();
  const checked = new Set(SOURCES.filter((s) => CADENCE_DROP_CHECKED.has(s.cadence)).map((s) => s.id));
  return res.results
    .filter((r) => checked.has(r.source_id) && r.before >= 50 && r.recent < 0.8 * r.before)
    .map((r) => ({
      kind: 'drop',
      subject: r.source_id,
      detail: `found ${r.recent} in the last 7 days, ${r.before} in the 7 days before`,
    }));
}

async function unknownFields(env: Env, now: Date): Promise<Finding[]> {
  const keys: string[] = [];
  let cursor: string | undefined;
  do {
    const page = await env.SETTINGS.list({ prefix: UNKNOWN_FIELDS_PREFIX, cursor });
    keys.push(...page.keys.map((k) => k.name));
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor && keys.length < MAX_ROWS);

  const since = now.getTime() - DAY;
  const out: Finding[] = [];
  for (let i = 0; i < keys.length; i += 100) {
    const got = await env.SETTINGS.get(keys.slice(i, i + 100), 'text');
    for (const [key, raw] of got) {
      if (!raw) continue;
      let v: { fields?: unknown; lastSeen?: unknown };
      try {
        v = JSON.parse(raw);
      } catch {
        continue;
      }
      if (typeof v.lastSeen !== 'string' || Date.parse(v.lastSeen) < since) continue;
      const fields = Array.isArray(v.fields) ? v.fields.filter((f) => typeof f === 'string') : [];
      out.push({
        kind: 'unknown-fields',
        subject: key.slice(UNKNOWN_FIELDS_PREFIX.length),
        detail: fields.join(', '),
      });
    }
  }
  return out;
}

async function budgetUse(env: Env, now: Date): Promise<Finding[]> {
  const days = [utcDay(now), utcDay(new Date(now.getTime() - DAY))];
  const res = await env.DB_CONTROL.prepare(
    'SELECT day, d1_writes, emails_sent FROM budget WHERE day IN (?1, ?2) ORDER BY day',
  )
    .bind(days[0], days[1])
    .all<{ day: string; d1_writes: number; emails_sent: number }>();
  const out: Finding[] = [];
  for (const r of res.results) {
    if (r.d1_writes > 0.8 * D1_DAILY_WRITE_LIMIT) {
      out.push({
        kind: 'budget',
        subject: `D1 writes ${r.day}`,
        detail: `${r.d1_writes} of ${D1_DAILY_WRITE_LIMIT}`,
      });
    }
    if (r.emails_sent > 0.8 * EMAIL_DAILY_CAP) {
      out.push({
        kind: 'budget',
        subject: `emails ${r.day}`,
        detail: `${r.emails_sent} of ${EMAIL_DAILY_CAP}`,
      });
    }
  }
  return out;
}

/** Each active GitHub host stop, or an hour today that reached the hourly cap. Both carry today's count. */
async function githubUse(env: Env, now: Date): Promise<Finding[]> {
  // Old per-source shares are only history; the share reads the current hour. A failed prune is retried tomorrow.
  await pruneGithubSourceBudget(env.DB_CONTROL, now).catch(() => 0);
  await pruneRateBudget(env.DB_CONTROL, now).catch(() => 0);
  // A failing GitHub meter read never stops the rest of the watchdog; it is reported as a finding instead.
  const u = await githubUsage(env.DB_CONTROL, now).catch(() => null);
  if (!u)
    return [{ kind: 'budget', subject: 'GitHub meter', detail: 'could not read the GitHub request meter' }];
  const out: Finding[] = [];
  for (const s of u.stops) {
    out.push({
      kind: 'budget',
      subject: 'GitHub stop',
      detail: `no requests to ${s.host === '*' ? 'any GitHub host' : s.host} until ${s.until} (${s.reason}, set ${s.at}); ${u.requestsToday} GitHub requests today`,
    });
  }
  if (u.busiestHour >= u.hourlyCap) {
    out.push({
      kind: 'budget',
      subject: `GitHub requests ${u.day}`,
      detail: `${u.requestsToday} today; an hour reached the cap of ${u.hourlyCap}`,
    });
  }
  return out;
}

async function failedRuns(env: Env, now: Date): Promise<Finding[]> {
  const since = new Date(now.getTime() - DAY).toISOString();
  const res = await env.DB_CONTROL.prepare(
    `SELECT source_id, status, error, started_at FROM runs
     WHERE COALESCE(finished_at, started_at) >= ?1 AND (status = 'failed' OR error IS NOT NULL)
     ORDER BY started_at LIMIT ?2`,
  )
    .bind(since, MAX_ROWS)
    .all<{ source_id: string; status: string; error: string | null; started_at: string }>();
  const bySource = new Map<string, { n: number; error: string | null }>();
  for (const r of res.results) {
    const g = bySource.get(r.source_id) ?? { n: 0, error: null };
    g.n++;
    g.error = r.error ?? g.error; // rows are oldest first, so the last error wins
    bySource.set(r.source_id, g);
  }
  return [...bySource].map(([id, g]) => ({
    kind: 'failed-runs',
    subject: id,
    detail: `${g.n} failed or errored run${g.n === 1 ? '' : 's'}, latest error: ${g.error ?? 'none'}`,
  }));
}

async function stuckJobs(env: Env, now: Date): Promise<Finding[]> {
  const since = new Date(now.getTime() - DAY).toISOString();
  const stale = new Date(now.getTime() - STALE_JOB_MS).toISOString();
  const res = await env.DB_CONTROL.prepare(
    `SELECT id, kind, source_id, status, created_at, error FROM jobs
     WHERE (status IN ('failed', 'timed_out') AND COALESCE(finished_at, created_at) >= ?1)
        OR (status IN ('queued', 'starting', 'running') AND created_at < ?2)
     ORDER BY created_at LIMIT ?3`,
  )
    .bind(since, stale, MAX_ROWS)
    .all<{
      id: string;
      kind: string;
      source_id: string | null;
      status: string;
      created_at: string;
      error: string | null;
    }>();
  return res.results.map((j) => ({
    kind: 'jobs',
    subject: j.id,
    detail: `${j.kind}${j.source_id ? ` for ${j.source_id}` : ''} is ${j.status} (created ${j.created_at})${j.error ? `: ${j.error}` : ''}`,
  }));
}

/** How many completed load jobs a watchdog run checks for skipped documents. */
const MAX_SKIP_CHECKS = 100;

/**
 * Documents a load job skipped for being over the size limit (e2b/jobs first-load writes `skipped.json`). The
 * job completes so the rest of the source loads; this finding is how those documents stay visible.
 */
async function skippedDocuments(env: Env, now: Date): Promise<Finding[]> {
  const since = new Date(now.getTime() - DAY).toISOString();
  const res = await env.DB_CONTROL.prepare(
    `SELECT id, source_id FROM jobs
     WHERE status = 'complete' AND kind IN ('first-load', 'big-file') AND finished_at >= ?1
     ORDER BY finished_at DESC LIMIT ?2`,
  )
    .bind(since, MAX_SKIP_CHECKS)
    .all<{ id: string; source_id: string | null }>();
  const out: Finding[] = [];
  for (const j of res.results) {
    const obj = await env.BUCKET.get(`${jobPrefix(j.id)}skipped.json`);
    if (!obj) continue;
    let count = 0;
    let refs: string[] = [];
    try {
      const body = (await obj.json()) as { count?: unknown; refs?: unknown };
      if (typeof body.count === 'number') count = body.count;
      if (Array.isArray(body.refs))
        refs = body.refs.filter((r): r is string => typeof r === 'string').slice(0, 5);
    } catch {
      // An unreadable file still means documents were skipped.
    }
    out.push({
      kind: 'jobs',
      subject: j.id,
      detail: `${j.source_id ?? 'job'} skipped ${count || 'some'} document(s) over the size limit${refs.length ? `: ${refs.join(', ')}` : ''}`,
    });
  }
  return out;
}

async function sendReport(env: Env, findings: Finding[], deps: WatchdogDeps): Promise<void> {
  const now = deps.now();
  const { subject, text } = formatReport(findings, now);
  const counts: Record<string, number> = {};
  for (const f of findings) counts[f.kind] = (counts[f.kind] ?? 0) + 1;

  const { OPS_EMAIL: mailer, OPS_EMAIL_TO: to, OPS_EMAIL_FROM: from } = env;
  if (!mailer || !to || !from || !ADDRESS.test(to) || !ADDRESS.test(from)) {
    deps.log('watchdog report: email skipped', { findings: findings.length, counts });
    return;
  }
  const domain = from.slice(from.indexOf('@') + 1);
  const raw = buildRawEmail({ from, to, subject, text, date: now, messageId: `<${deps.newId()}@${domain}>` });
  await mailer.send(new EmailMessage(from, to, raw));
  deps.log('watchdog report: email sent', { findings: findings.length, counts });
}
