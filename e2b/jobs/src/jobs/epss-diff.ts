import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { type EpssValue, epssMoved } from '@ti/core/epss';
import { normaliseId } from '@ti/core/ids';
import type { InboxRow } from '@ti/core/inbox';
import { epssBand } from '@ti/linker/detect';
import { download } from '../lib/download.ts';
import { writeInbox } from '../lib/inbox.ts';
import { type LakeFormat, lakeObjectKey, readLakePart, writeLakePart } from '../lib/lake.ts';
import { deterministicUlid } from '../lib/ulid.ts';
import { dayStartMs, dayString, lakeDeps, withScratch, YMD } from '../lib/work.ts';
import type { Job, JobContext, JobDeps } from '../types.ts';

/** FIRST's data page (Nov 2026). The host redirects, so `download` follows redirects. */
export const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
/** FIRST's dated files: one per score day. */
export const epssDayUrl = (day: string): string =>
  `https://epss.empiricalsecurity.com/epss_scores-${day}.csv.gz`;
export const MAX_BAD_RATIO = 0.01;
export const MAX_CHANGES = 50_000;
/**
 * Written once a run has sent scores. The first run is "no stored scores and no marker": the loader can lag a
 * day behind (it defers chunks over budget), so empty storage alone would backfill twice. Outside the year folders
 * that lake readers list.
 */
export const EPSS_STATE_KEY = 'lake/epss/epss/state/scores-sent.json';

/** Days of history read on the first run (no stored scores). Measured cost is in SPEC.md. */
export const EPSS_BACKFILL_DAYS = 14;
/** Most `epss` plus `epss_history` rows one run may send (ti-api takes 5,000 chunks of 500). */
export const MAX_EPSS_ROWS = 2_000_000;
/** Most stored CVEs a day's file may lack before nothing is deleted. */
export const MAX_GONE_RATIO = 0.01;
const CVE = /^CVE-\d{4}-\d{4,7}$/i;
// FIRST's header values are copied into every row, so they must look like what FIRST publishes.
// The same pattern MCP accepts (apps/mcp/src/tools/risk-format.ts), so every stored model is shown everywhere.
const MODEL = /^v?[0-9]{4}\.[0-9]{2}\.[0-9]{2}$|^v[0-9][A-Za-z0-9.-]{0,20}$/;
const SCORE_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:?\d{2})$/;

export interface EpssRow {
  cve: string;
  epss: number;
  percentile: number;
  model_version: string;
  score_date: string;
}

/**
 * Parses `#model_version:v…,score_date:…` then the `cve,epss,percentile` CSV. Rows that do not parse are
 * counted; the caller decides how many are too many.
 */
export function parseEpss(text: string): { rows: EpssRow[]; bad: number; day: string } {
  const lines = text.split(/\r?\n/);
  let i = 0;
  while (i < lines.length && lines[i]?.trim() === '') i++;
  const comment = lines[i] ?? '';
  if (!comment.startsWith('#')) throw new Error('EPSS file has no #model_version comment line');
  const meta: Record<string, string> = {};
  for (const part of comment.slice(1).split(',')) {
    const at = part.indexOf(':');
    if (at > 0) meta[part.slice(0, at).trim()] = part.slice(at + 1).trim();
  }
  const model = meta.model_version;
  const scoreDate = meta.score_date;
  if (!model || !scoreDate) throw new Error('EPSS comment line lacks model_version or score_date');
  if (!MODEL.test(model)) throw new Error('EPSS model_version is malformed');
  if (!SCORE_DATE.test(scoreDate)) throw new Error('EPSS score_date is not an ISO timestamp');
  const day = scoreDate.slice(0, 10);
  if (!YMD.test(day)) throw new Error('EPSS score_date is not a date');
  i++;
  if ((lines[i] ?? '').trim() !== 'cve,epss,percentile')
    throw new Error('EPSS file has an unexpected header');
  i++;

  const rows: EpssRow[] = [];
  let bad = 0;
  for (; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.trim() === '') continue;
    const [cve, epss, pct, ...extra] = line.split(',');
    const e = Number(epss);
    const p = Number(pct);
    if (
      extra.length > 0 ||
      !cve ||
      !CVE.test(cve) ||
      epss === '' ||
      pct === '' ||
      !Number.isFinite(e) ||
      !Number.isFinite(p) ||
      e < 0 ||
      e > 1 ||
      p < 0 ||
      p > 1
    ) {
      bad++;
      continue;
    }
    rows.push({
      cve: cve.toUpperCase(),
      epss: e,
      percentile: p,
      model_version: model,
      score_date: scoreDate,
    });
  }
  return { rows, bad, day };
}

export interface StoredEpss extends EpssValue {
  /** The score_date (ISO) of the file the stored value came from. */
  modified: string;
}

export interface EpssDay {
  day: string;
  rows: EpssRow[];
}

export interface EpssWrites {
  /** Scores as they stand after the days applied so far (stored, then each day). */
  state: Map<string, StoredEpss>;
  /** New current rows: one per CVE whose shown value moved (or that is new), with its last value. */
  current: Map<string, StoredEpss>;
  /** Replaced values: (key, day the replaced value was scored), oldest first. */
  history: InboxRow[];
}

export const newEpssWrites = (stored: ReadonlyMap<string, StoredEpss>): EpssWrites => ({
  state: new Map(stored),
  current: new Map(),
  history: [],
});

/**
 * Applies one day's file to `w`. A CVE is written when `epssMoved` says its shown value moved; the value it
 * replaces goes to `epss_history` under the day that value was scored. Days must come oldest first.
 */
export function applyEpssDay(w: EpssWrites, rows: readonly EpssRow[]): void {
  for (const r of rows) {
    const key = normaliseId(r.cve);
    const before = w.state.get(key);
    const next: StoredEpss = {
      epss: r.epss,
      pct: r.percentile,
      model: r.model_version,
      modified: r.score_date,
    };
    if (before && before.modified >= next.modified) continue; // never go back in time
    if (!epssMoved(before, next)) continue;
    if (before)
      w.history.push({
        table: 'epss_history',
        op: 'upsert',
        row: {
          key,
          day: before.modified.slice(0, 10),
          epss: before.epss,
          pct: before.pct,
          model: before.model,
        },
      });
    w.state.set(key, next);
    w.current.set(key, next);
  }
}

/** `applyEpssDay` over each day, oldest first. Pure. */
export function planEpssWrites(
  stored: ReadonlyMap<string, StoredEpss>,
  days: readonly EpssDay[],
): EpssWrites {
  const w = newEpssWrites(stored);
  for (const d of days) applyEpssDay(w, d.rows);
  return w;
}

/** Days `from`..`to` inclusive, oldest first. */
export function daysBetween(fromMs: number, toMs: number): string[] {
  const out: string[] = [];
  for (let t = fromMs; t <= toMs; t += 86_400_000) out.push(dayString(t));
  return out;
}

/**
 * Today's EPSS scores go to lake/. Hot CVEs that changed band since yesterday become `changes` rows. Every CVE
 * whose shown score moved gets a new `epss` row (the replaced value goes to `epss_history`), and the day gets an
 * `epss_days` row with the upstream line count.
 */
export async function run(job: Job, ctx: JobContext, jobDeps: JobDeps = {}): Promise<void> {
  if (job.sourceId !== 'epss') throw new Error('epss-diff needs sourceId "epss"');
  const url = job.url ?? EPSS_URL;
  const { rows, bad, day } = await withScratch(job.id, async (dir) => {
    const dest = join(dir, 'epss.csv');
    const got = await download(url, dest, {
      ...(jobDeps.fetch ? { fetch: jobDeps.fetch } : {}),
      ...(jobDeps.sleep ? { sleep: jobDeps.sleep } : {}),
    });
    ctx.log('downloaded', { bytes: got.bytes });
    return parseEpss(await readFile(dest, 'utf8'));
  });
  const total = rows.length + bad;
  ctx.log('parsed', { rows: rows.length, bad, day });
  if (rows.length === 0) throw new Error('EPSS file has no usable rows');
  if (bad / total > MAX_BAD_RATIO) throw new Error(`EPSS file has too many bad rows (${bad} of ${total})`);

  const dayMs = dayStartMs(day);
  const year = Number(day.slice(0, 4));
  const lake = lakeDeps(job.id, jobDeps, ctx.log);
  const part = await writeLakePart(
    rows as unknown as Record<string, unknown>[],
    { cve: 'VARCHAR', epss: 'DOUBLE', percentile: 'DOUBLE', model_version: 'VARCHAR', score_date: 'VARCHAR' },
    lake,
  );
  // The same key on a rerun: the part is overwritten.
  await ctx.api.putObject(
    lakeObjectKey('epss', 'epss', year, day, part.format),
    part.bytes,
    'application/octet-stream',
  );
  ctx.log('lake part written', { format: part.format, bytes: part.bytes.byteLength });

  // Yesterday's part, in whichever format it was written.
  const prevDay = dayString(dayMs - 86_400_000);
  let prev: Record<string, unknown>[] | null = null;
  for (const format of ['parquet', 'ndjson.gz'] as LakeFormat[]) {
    const bytes = await ctx.api.getObject(
      lakeObjectKey('epss', 'epss', Number(prevDay.slice(0, 4)), prevDay, format),
    );
    if (bytes) {
      prev = await readLakePart(bytes, format, lake);
      break;
    }
  }

  const changes: InboxRow[] = [];
  if (!prev) {
    ctx.log('no previous day', { day: prevDay });
  } else {
    const before = new Map(prev.map((r) => [normaliseId(String(r.cve)), Number(r.epss)]));
    const today = new Map(rows.map((r) => [normaliseId(r.cve), r.epss]));
    let hot = 0;
    for await (const v of ctx.api.allRows('vulns')) {
      if (v.hot !== 1 && v.hot !== true) continue;
      hot++;
      const key = normaliseId(String(v.key));
      const was = before.get(key);
      const is = today.get(key);
      if (was === undefined || is === undefined || epssBand(was) === epssBand(is)) continue;
      changes.push({
        table: 'changes',
        op: 'upsert',
        row: {
          id: deterministicUlid(dayMs, `epss_band:${key}:${day}`),
          entity_key: key,
          kind: 'epss_band',
          old: String(was),
          new: String(is),
          at: `${day}T00:00:00Z`,
          source: 'epss',
        },
      });
      if (changes.length > MAX_CHANGES) throw new Error('epss-diff found too many changes');
    }
    ctx.log('diffed', { hot, changes: changes.length });
  }
  changes.sort((a, b) => String(a.row.entity_key).localeCompare(String(b.row.entity_key)));

  // Current scores (SPEC epss-vulnrichment, part A): compare with what is stored, never with yesterday's file.
  const stored = new Map<string, StoredEpss>();
  for await (const r of ctx.api.allRows('epss')) {
    stored.set(String(r.key), {
      epss: Number(r.epss),
      pct: Number(r.pct),
      model: String(r.model),
      modified: String(r.modified),
    });
  }
  ctx.log('stored scores read', { rows: stored.size });
  const writes = newEpssWrites(stored);
  const sentBefore = (await ctx.api.getObject(EPSS_STATE_KEY)) !== null;
  if (stored.size === 0 && !sentBefore) await backfill(writes, dayMs, ctx, jobDeps);
  else if (stored.size === 0) ctx.log('no stored scores yet, but an earlier run sent them: no backfill');
  applyEpssDay(writes, rows);
  // A CVE FIRST no longer scores (rejected, merged) has no current row: one only a backfill day had is never
  // written, and a stored one is deleted (its history stays). A file missing more than MAX_GONE_RATIO of the
  // stored CVEs is more likely cut short than right, so then nothing is deleted.
  const today = new Set(rows.map((r) => normaliseId(r.cve)));
  for (const k of [...writes.current.keys()]) if (!today.has(k)) writes.current.delete(k);
  const gone = [...stored.keys()].filter((k) => !today.has(k)).sort();
  const deletes: InboxRow[] =
    gone.length <= stored.size * MAX_GONE_RATIO
      ? gone.map((key) => ({ table: 'epss', op: 'delete', row: { key } }))
      : [];
  if (gone.length > 0) ctx.log('scores gone upstream', { gone: gone.length, deleted: deletes.length });

  const fetchedAt = (jobDeps.now ?? (() => new Date()))().toISOString();
  const current: InboxRow[] = [...writes.current.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, v]) => ({
      table: 'epss',
      op: 'upsert',
      row: {
        key,
        epss: v.epss,
        pct: v.pct,
        model: v.model,
        modified: v.modified,
        fetched_at: fetchedAt,
        job_id: job.id,
      },
    }));
  const scoreRows = writes.history.length + current.length + deletes.length;
  if (scoreRows > MAX_EPSS_ROWS) throw new Error(`epss-diff would send too many rows (${scoreRows})`);
  const first = rows[0] as EpssRow;
  const dayRow: InboxRow = {
    table: 'epss_days',
    op: 'upsert',
    row: {
      day,
      model: first.model_version,
      score_date: first.score_date,
      upstream_rows: total,
      bad_rows: bad,
      written: scoreRows,
      fetched_at: fetchedAt,
      job_id: job.id,
    },
  };
  ctx.log('scores planned', { current: current.length, history: writes.history.length, upstream: total });

  // The day row is sent last, but the loader writes chunks independently, so it can land before some score rows.
  const all = [...changes, ...writes.history, ...current, ...deletes, dayRow];
  // Before the inbox, whose manifest must be the last object a job writes. If the inbox write then fails, the next
  // run skips the backfill; deleting EPSS_STATE_KEY makes it backfill again.
  if (!sentBefore) {
    await ctx.api.putObject(
      EPSS_STATE_KEY,
      JSON.stringify({ firstDay: day, jobId: job.id }),
      'application/json',
    );
  }
  const { chunks } = await writeInbox(ctx.api, job.id, all, jobDeps.now);
  ctx.log('inbox written', { chunks, rows: all.length });
}

/**
 * First run only: applies FIRST's dated files for the EPSS_BACKFILL_DAYS days before `dayMs`, oldest first, so
 * history starts there. A missing or unreadable day is logged and skipped.
 */
async function backfill(writes: EpssWrites, dayMs: number, ctx: JobContext, jobDeps: JobDeps): Promise<void> {
  const days = daysBetween(dayMs - EPSS_BACKFILL_DAYS * 86_400_000, dayMs - 86_400_000);
  let read = 0;
  for (const d of days) {
    try {
      const parsed = await withScratch(`epss-${d}`, async (dir) => {
        const dest = join(dir, 'epss.csv');
        await download(epssDayUrl(d), dest, {
          ...(jobDeps.fetch ? { fetch: jobDeps.fetch } : {}),
          ...(jobDeps.sleep ? { sleep: jobDeps.sleep } : {}),
        });
        return parseEpss(await readFile(dest, 'utf8'));
      });
      const n = parsed.rows.length + parsed.bad;
      if (parsed.day !== d || parsed.rows.length === 0 || parsed.bad / n > MAX_BAD_RATIO) {
        ctx.log('backfill day skipped', { day: d, reason: 'unusable file' });
        continue;
      }
      applyEpssDay(writes, parsed.rows);
      read++;
    } catch (err) {
      ctx.log('backfill day skipped', {
        day: d,
        reason: err instanceof Error ? err.message.slice(0, 200) : 'error',
      });
    }
  }
  ctx.log('backfill read', { days: read, of: days.length, history: writes.history.length });
}
