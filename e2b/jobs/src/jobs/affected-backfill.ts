/**
 * affected-backfill: fills `package_advisories` and `affected` for the history already loaded.
 *
 * It reads R2 only (`lake/records/<source>/` and `raw/<source>/`) and writes through the MTI API. Its sandbox
 * is created with a network limit that reaches the API alone; the job checks that before it does anything.
 * It loads at steady priority under its own daily cap (`DAILY_WRITE_CAP`), apart from the first-load cap.
 *
 * Runbook
 * 1. Deploy this change.
 * 2. Refresh the lake. For each package source, start `first-load`
 *    (`{ kind: 'first-load', sourceId, requestId, reason, url? }`). Git sources need `url` set to the archive of
 *    the branch's head commit. Send no `cursor`, so the source's cursor stays where it is. Run them on days
 *    with no other first-load.
 * 3. Dry run. Start `affected-backfill` (`POST /internal/jobs { kind: 'affected-backfill', reason }`). Read
 *    `jobs/<id>/counts.json`. `oldFormat` should be near 0 for the git sources. For `osv`, `debian` and
 *    `ubuntu` it counts records outside the refresh's newest 10,000.
 * 4. Fill. Start the job once a day until every source is done. A second start on the same UTC day writes only
 *    the rest of that day's cap. Do not run it on a day a first-load is loading: the meter is shared.
 * 5. Check staging (see SPEC.md, acceptance criterion 14).
 *
 * Malicious pass. `{ only: 'malicious', sources?: [...] }` (default: every package source) reads the same lake
 * parts but sends only records flagged malicious by CWE-506 (MAL- ids and the OpenSSF source are treated as
 * malicious at check time already). Lake records parsed before the flag existed carry no CWE, so run the lake
 * refresh (step 2) for the source first, then this pass. A source this pass finished re-opens when a newer
 * lake part appears, as in the main pass. Its state lives at `MALICIOUS_STATE_KEY`; the main state is only
 * read, to share the day's cap. No dry run. A refresh also re-opens the source in the main pass: when the
 * malicious pass has covered it, set the main state's `completedAt` for it past the refresh's part.
 *
 * Recovery pass. `{ only: 'recover', jobs?: { <source>: [<job id>, ...] }, dryRun? }` sends, whole and with deletes,
 * the package rows load jobs left out (./affected-recover.ts). The collector's 02:30 cron starts it on its own while a
 * pending marker exists.
 *
 * Recovery. If a run fails after logging `state written`, its chunks may not have been queued. Set that
 * source's `after` back to the run's logged `from`. Every write is idempotent.
 */
import { gunzipSync } from 'node:zlib';
import { MAX_RECOVER_DAILY_CAP, MIN_RECOVER_DAILY_CAP, RECOVER_DAILY_CAP } from '@ti/core/budget';
import { normaliseId } from '@ti/core/ids';
import type { InboxRow } from '@ti/core/inbox';
import { MAX_ROWS_PER_CHUNK } from '@ti/core/inbox';
import { canIngest } from '@ti/core/licence';
import { jobPrefix } from '@ti/core/r2-keys';
import type { AdvisoryRecord, ParsedRecord, RangeType } from '@ti/core/types';
import { affectedRows, packageCost, packageWrites, type SkipReason } from '@ti/linker/affected';
import { isAdvisoryRecord } from '@ti/linker/kinds';
import { loadParser, type ParserModule } from '@ti/parsers/load';
import { isMalicious } from '@ti/parsers/osv';
import { SOURCES, type SourceConfig } from '@ti/sources/registry';
import { checkEgress } from '../lib/egress.ts';
import { writeInboxChunks } from '../lib/inbox.ts';
import { type LakeFormat, readLakePart } from '../lib/lake.ts';
import { lakeDeps } from '../lib/work.ts';
import type { Job, JobContext, JobDeps } from '../types.ts';

export const PACKAGE_PARSERS = [
  'osv-ghsa',
  'osv',
  'osv-malicious',
  'cve-json5',
  'osv-debian',
  'osv-ubuntu',
] as const;
export const DAILY_WRITE_CAP = 600_000;
export const RUN_BUDGET_MS = 40 * 60 * 1000;
export const MAX_SOURCE_BYTES = 8 * 1024 ** 3;
export const MAX_COPIES = 2_000_000;
export const STATE_KEY = 'lake/state/affected-backfill/state.json';
export const MALICIOUS_STATE_KEY = 'lake/state/affected-backfill/malicious.json';
/** The recovery pass's state (./affected-recover.ts): only its day and `writesToday` matter, for the shared cap. */
export const RECOVER_STATE_KEY = 'lake/state/affected-backfill/recover.json';

export interface BackfillOptions {
  /** `recover` runs the recovery pass instead (./affected-recover.ts). */
  only?: 'malicious' | 'recover';
  /** Source ids; default every package source. */
  sources?: readonly string[];
  /** `recover` only: load jobs by source, on top of the pending markers. */
  jobs?: Readonly<Record<string, readonly string[]>>;
  /** `recover` only: count, write only `jobs/<id>/counts.json` and `jobs/<id>/recover-ids.tsv`. */
  dryRun?: boolean;
  /** `recover` only, set by ti-api (never the caller): this environment's recovery cap (`AFFECTED_RECOVER_DAILY_CAP`). */
  dailyWriteCap?: number;
  /** `recover` only, set by ti-api: today's D1 write meter when the job started. */
  meterAtStart?: number;
  /**
   * `recover` only, set by ti-api: what to leave under the watchdog line for the rest of the day's normal writes,
   * measured over the last days (normalWriteReserve in @ti/core/budget).
   */
  steadyReserve?: number;
}
const JOB_ID_RE = /^[0-9A-HJKMNP-TV-Z]{26}(-[0-9]{1,5})?$/;

export interface SourceState {
  after: string | null;
  done: boolean;
  completedAt: string | null;
  records: number;
  rows: number;
  writes: number;
}
export interface BackfillState {
  v: 1;
  countedBy: string | null;
  day: string;
  writesToday: number;
  sources: Record<string, SourceState>;
}
export interface BackfillLimits {
  dailyWriteCap: number;
  runBudgetMs: number;
}
const DEFAULT_LIMITS: BackfillLimits = { dailyWriteCap: DAILY_WRITE_CAP, runBudgetMs: RUN_BUDGET_MS };

export interface BackfillCounts {
  jobId: string;
  createdAt: string;
  dailyWriteCap: number;
  sources: Record<
    string,
    {
      copies: number;
      latest: number;
      oldFormat: number;
      parseFailures: number;
      packageRecords: number;
      rows: number;
      writes: number;
      byEcosystem: Record<string, { rows: number; writes: number }>;
      byRangeType: Record<RangeType, number>;
      skipped: Partial<Record<SkipReason, number>>;
    }
  >;
  total: { rows: number; writes: number; days: number };
}

const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;
const isDay = (v: unknown): v is string => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v);

/** Checks every field by hand (the sandbox package has no zod). Throws on anything unexpected. */
export function parseState(bytes: Uint8Array): BackfillState {
  const bad = (why: string): never => {
    throw new Error(`affected-backfill: malformed state (${why})`);
  };
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return bad('not JSON');
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return bad('not an object');
  const o = raw as Record<string, unknown>;
  if (o.v !== 1) bad('v');
  if (o.countedBy !== null && typeof o.countedBy !== 'string') bad('countedBy');
  if (!isDay(o.day)) bad('day');
  if (!isInt(o.writesToday)) bad('writesToday');
  if (typeof o.sources !== 'object' || o.sources === null || Array.isArray(o.sources)) bad('sources');
  const sources: Record<string, SourceState> = {};
  for (const [id, s] of Object.entries(o.sources as Record<string, unknown>)) {
    if (typeof s !== 'object' || s === null || Array.isArray(s)) return bad(`source ${id}`);
    const e = s as Record<string, unknown>;
    if (e.after !== null && typeof e.after !== 'string') bad(`${id}.after`);
    if (typeof e.done !== 'boolean') bad(`${id}.done`);
    if (
      e.completedAt !== null &&
      (typeof e.completedAt !== 'string' || Number.isNaN(Date.parse(e.completedAt)))
    )
      bad(`${id}.completedAt`);
    if (!isInt(e.records) || !isInt(e.rows) || !isInt(e.writes)) bad(`${id} counters`);
    sources[id] = {
      after: e.after as string | null,
      done: e.done as boolean,
      completedAt: e.completedAt as string | null,
      records: e.records as number,
      rows: e.rows as number,
      writes: e.writes as number,
    };
  }
  return {
    v: 1,
    countedBy: o.countedBy as string | null,
    day: o.day as string,
    writesToday: o.writesToday as number,
    sources,
  };
}

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const ULID_RE = /[0-7][0-9A-HJKMNP-TV-Z]{25}/;
/** The time in a ULID's first 10 characters, ms. NaN when it is not one. */
function ulidTime(id: string): number {
  if (!/^[0-7][0-9A-HJKMNP-TV-Z]{9}/.test(id)) return Number.NaN;
  let t = 0;
  for (const ch of id.slice(0, 10)) t = t * 32 + CROCKFORD.indexOf(ch);
  return t;
}

export interface Copy {
  record: AdvisoryRecord;
  modified: string;
  origin: string; // receipt run id or lake job id: time-ordered ULIDs
  from: 'lake' | 'raw';
}

export const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Records the malicious pass sends: those whose parsed flag is set by CWE-506 alone. A MAL- id or the OpenSSF
 * source is already treated as malicious at check time, so re-sending those would only spend the cap.
 */
function asMalicious(a: AdvisoryRecord): AdvisoryRecord | null {
  if (a.malicious !== true || isMalicious(a.source, a.sourceId, [])) return null;
  return a;
}

export function packageSources(only?: readonly string[]): SourceConfig[] {
  const order = PACKAGE_PARSERS as readonly string[];
  return SOURCES.filter((s) => only === undefined || only.includes(s.id))
    .filter(
      // `pull` is unset only for sources that arrive inside another source's files (cisa-vulnrichment).
      (s) =>
        s.parser !== undefined && order.includes(s.parser) && s.pull !== undefined && canIngest(s.licence),
    )
    .sort((a, b) => order.indexOf(a.parser as string) - order.indexOf(b.parser as string));
}

export interface History {
  latest: Map<string, Copy>;
  copies: number;
  oldFormat: number;
  parseFailures: number;
}

/**
 * The newest copy of every record of `source`, from its lake parts and raw receipts. With `origins` (load job ids),
 * only lake rows those jobs wrote count, and receipts are not read: the recovery pass works on exactly the records
 * those jobs carried.
 */
export async function loadHistory(
  source: SourceConfig,
  parser: ParserModule,
  job: Job,
  ctx: JobContext,
  jobDeps: JobDeps,
  origins?: ReadonlySet<string>,
): Promise<History> {
  const h: History = { latest: new Map(), copies: 0, oldFormat: 0, parseFailures: 0 };
  const lakeFiles: { key: string; size: number }[] = [];
  const rawFiles: { key: string; size: number }[] = [];
  let bytes = 0;
  for await (const o of ctx.api.list(`lake/records/${source.id}/`)) {
    // Load jobs name their parts `part-<job id>[-p<n>]` (first-load.ts). With `origins`, another job's part is not
    // downloaded at all; rows are still filtered by `job_id` below.
    const named =
      /\/part-([0-9A-HJKMNP-TV-Z]{26}(?:-[0-9]{1,5})?)(?:-p[0-9]+)?\.(?:parquet|ndjson\.gz)$/.exec(
        o.key,
      )?.[1];
    if (origins && named && !origins.has(named)) continue;
    lakeFiles.push(o);
    bytes += o.size;
  }
  if (!origins)
    for await (const o of ctx.api.list(`raw/${source.id}/`)) {
      rawFiles.push(o);
      bytes += o.size;
    }
  if (bytes > MAX_SOURCE_BYTES)
    throw new Error(`affected-backfill: ${source.id} is over ${MAX_SOURCE_BYTES} bytes`);

  const keep = (record: AdvisoryRecord, origin: string, from: Copy['from']) => {
    h.copies++;
    if (h.copies > MAX_COPIES)
      throw new Error(`affected-backfill: ${source.id} is over ${MAX_COPIES} copies`);
    const modified = typeof record.modified === 'string' ? record.modified : '';
    const key = `${record.source}\u0000${normaliseId(record.sourceId)}`;
    const have = h.latest.get(key);
    // Highest `modified`; on a tie the later origin.
    if (!have || modified > have.modified || (modified === have.modified && origin >= have.origin))
      h.latest.set(key, { record, modified, origin, from });
  };

  for (const f of lakeFiles) {
    const format: LakeFormat | null = f.key.endsWith('.parquet')
      ? 'parquet'
      : f.key.endsWith('.ndjson.gz')
        ? 'ndjson.gz'
        : null;
    const origin = /part-([0-9A-Z]{26})/.exec(f.key)?.[1];
    if (!format || !origin) continue;
    const body = await ctx.api.getObject(f.key);
    if (!body) continue;
    const rows = await readLakePart(body, format, lakeDeps(job.id, jobDeps, ctx.log));
    for (const row of rows) {
      let rec: unknown;
      try {
        rec = typeof row.record === 'string' ? JSON.parse(row.record) : row.record;
      } catch {
        continue;
      }
      if (typeof rec !== 'object' || rec === null || !isAdvisoryRecord(rec as ParsedRecord)) continue;
      const rowOrigin = typeof row.job_id === 'string' && row.job_id ? row.job_id : origin;
      if (origins && !origins.has(rowOrigin)) continue;
      const a = rec as AdvisoryRecord;
      if (typeof a.reviewed !== 'boolean') {
        h.copies++;
        h.oldFormat++;
        continue;
      }
      keep(a, rowOrigin, 'lake');
    }
  }

  for (const f of rawFiles) {
    const run = /\/([0-9A-Z]{26})-\d+\.ndjson\.gz$/.exec(f.key)?.[1];
    if (!run || !ULID_RE.test(run)) continue;
    const body = await ctx.api.getObject(f.key);
    if (!body) continue;
    let text: string;
    try {
      text = gunzipSync(body).toString('utf8');
    } catch {
      h.parseFailures++;
      continue;
    }
    for (const line of text.split('\n')) {
      if (!line.startsWith('{')) continue;
      let item: { type?: unknown; body?: unknown };
      try {
        item = JSON.parse(line) as typeof item;
      } catch {
        continue;
      }
      if (item.type !== 'item' || item.body === undefined) continue;
      try {
        const parsed = parser.parse(item.body);
        const records = (Array.isArray(parsed) ? parsed : parsed.records) as ParsedRecord[];
        for (const r of records) if (isAdvisoryRecord(r)) keep(r, run, 'raw');
      } catch {
        h.parseFailures++;
      }
    }
  }
  return h;
}

const emptyCounts = (): BackfillCounts['sources'][string] => ({
  copies: 0,
  latest: 0,
  oldFormat: 0,
  parseFailures: 0,
  packageRecords: 0,
  rows: 0,
  writes: 0,
  byEcosystem: {},
  byRangeType: { SEMVER: 0, ECOSYSTEM: 0, EXACT: 0 },
  skipped: {},
});

function freshSource(): SourceState {
  return { after: null, done: false, completedAt: null, records: 0, rows: 0, writes: 0 };
}

export async function backfill(
  job: Job,
  ctx: JobContext,
  jobDeps: JobDeps = {},
  limits: BackfillLimits = DEFAULT_LIMITS,
  opts: BackfillOptions = {},
): Promise<void> {
  if (opts.only === 'recover')
    throw new Error('affected-backfill: the recovery pass is recover(), not backfill()');
  const malicious = opts.only === 'malicious';
  const stateKey = malicious ? MALICIOUS_STATE_KEY : STATE_KEY;
  const now = jobDeps.now ?? (() => new Date());
  // 1. Egress check.
  await checkEgress('affected-backfill', jobDeps);

  // 2. State, and the clock.
  const started = now().getTime();
  const today = now().toISOString().slice(0, 10);
  const stored = await ctx.api.getObject(stateKey);
  // The malicious pass has no dry run: a non-null `countedBy` from the start.
  const state: BackfillState = stored
    ? parseState(stored)
    : { v: 1, countedBy: malicious ? job.id : null, day: today, writesToday: 0, sources: {} };
  if (state.day !== today) {
    state.day = today;
    state.writesToday = 0;
  }
  const dry = state.countedBy === null;
  // One daily cap for all three passes: each reads the others' state (never writes it). The recovery pass runs from
  // the 02:30 cron, so a pass started by hand later that day gets only what it left.
  let otherToday = 0;
  for (const key of [malicious ? STATE_KEY : MALICIOUS_STATE_KEY, RECOVER_STATE_KEY]) {
    const bytes = await ctx.api.getObject(key);
    const other = bytes ? parseState(bytes) : null;
    if (other && other.day === today) otherToday += other.writesToday;
  }
  if (opts.sources) {
    const known = new Set(packageSources().map((s) => s.id));
    for (const id of opts.sources)
      if (!known.has(id)) throw new Error(`affected-backfill: ${id} is not a package source`);
  }

  const counts: BackfillCounts = {
    jobId: job.id,
    createdAt: now().toISOString(),
    dailyWriteCap: limits.dailyWriteCap,
    sources: {},
    total: { rows: 0, writes: 0, days: 0 },
  };

  const chunks: InboxRow[][] = [];
  let current: InboxRow[] = [];
  const flush = () => {
    if (current.length > 0) chunks.push(current);
    current = [];
  };
  let remaining = limits.dailyWriteCap - state.writesToday - otherToday;
  let stopped = false;
  let emitted = 0;

  for (const source of packageSources(opts.sources)) {
    if (stopped) break;
    const mine = state.sources[source.id] ?? freshSource();
    // 2. Picked: not done, or done with a lake part newer than `completedAt`. Re-opened sources write only
    // records whose latest copy comes from such a part.
    let reopenAfter: number | null = null;
    // Both passes re-open a done source when a newer lake part exists (for the malicious pass: a lake refresh
    // after the parser change, which is what carries the flag).
    if (!dry && mine.completedAt !== null) reopenAfter = Date.parse(mine.completedAt);
    if (!dry && mine.done && mine.completedAt !== null) {
      let newer = false;
      for await (const o of ctx.api.list(`lake/records/${source.id}/`)) {
        const id = /part-([0-9A-Z]{26})/.exec(o.key)?.[1];
        if (id && ulidTime(id) > (reopenAfter as number)) {
          newer = true;
          break;
        }
      }
      if (!newer) continue;
      mine.done = false;
      mine.after = null;
    }
    if (!dry && mine.done) continue;

    // 3. History.
    const parser = await loadParser(source.parser as string);
    const h = await loadHistory(source, parser, job, ctx, jobDeps);
    let latest = [...h.latest.values()];
    if (malicious) {
      latest = latest.flatMap((c) => {
        const record = asMalicious(c.record);
        return record ? [{ ...c, record }] : [];
      });
    }
    if (!dry && reopenAfter !== null) {
      const since = reopenAfter;
      latest = latest.filter((c) => c.from === 'lake' && ulidTime(c.origin) > since);
    }
    latest.sort((a, b) => cmp(normaliseId(a.record.sourceId), normaliseId(b.record.sourceId)));

    if (dry) {
      // 4. Dry run: count everything, write nothing.
      const c = emptyCounts();
      c.copies = h.copies;
      c.latest = h.latest.size;
      c.oldFormat = h.oldFormat;
      c.parseFailures = h.parseFailures;
      for (const copy of latest) {
        const plan = affectedRows(copy.record);
        for (const [why, n] of Object.entries(plan.skipped) as [SkipReason, number][])
          c.skipped[why] = (c.skipped[why] ?? 0) + n;
        const rows = packageWrites(copy.record, plan, { ranges: [] });
        if (rows.length === 0) continue;
        c.packageRecords++;
        c.rows += rows.length;
        c.writes += packageCost(rows);
        for (const r of rows) {
          if (r.table !== 'affected') continue;
          const base = String(r.row.ecosystem).split(':')[0] as string;
          const e = c.byEcosystem[base] ?? { rows: 0, writes: 0 };
          c.byEcosystem[base] = e;
          e.rows++;
          e.writes += packageCost([r]);
          c.byRangeType[r.row.range_type as RangeType]++;
        }
      }
      counts.sources[source.id] = c;
      counts.total.rows += c.rows;
      counts.total.writes += c.writes;
      state.sources[source.id] = mine;
      ctx.log('counted', { source: source.id, latest: c.latest, rows: c.rows, units: c.writes });
      continue;
    }

    // 5. Write run.
    const from = mine.after;
    let records = 0;
    let rowsOut = 0;
    let units = 0;
    let finished = true;
    for (const copy of latest) {
      const id = normaliseId(copy.record.sourceId);
      if (mine.after !== null && cmp(id, mine.after) <= 0) continue;
      if (now().getTime() - started >= limits.runBudgetMs) {
        finished = false;
        break;
      }
      const rows = packageWrites(copy.record, affectedRows(copy.record), { ranges: [] });
      const cost = packageCost(rows);
      if (cost > remaining) {
        finished = false;
        break;
      }
      if (rows.length > 0) {
        if (current.length + rows.length > MAX_ROWS_PER_CHUNK) flush();
        current.push(...rows);
        remaining -= cost;
        units += cost;
        rowsOut += rows.length;
        records++;
      }
      mine.after = id;
    }
    mine.records += records;
    mine.rows += rowsOut;
    mine.writes += units;
    emitted += units;
    if (finished) {
      mine.done = true;
      mine.completedAt = now().toISOString();
    } else stopped = true;
    state.sources[source.id] = mine;
    ctx.log('source', {
      source: source.id,
      from,
      to: mine.after,
      records,
      sent: records,
      rows: rowsOut,
      units,
      done: finished,
      ...(malicious ? { only: 'malicious' } : {}),
    });
  }
  flush();

  // 6. Chunks, then the manifest, then the state.
  if (dry) {
    counts.total.days = Math.ceil(counts.total.writes / limits.dailyWriteCap);
    await ctx.api.putObject(`jobs/${job.id}/counts.json`, JSON.stringify(counts), 'application/json');
    state.countedBy = job.id;
    ctx.log('counted', { rows: counts.total.rows, units: counts.total.writes, days: counts.total.days });
  } else {
    state.writesToday += emitted;
  }
  await writeInboxChunks(ctx.api, job.id, chunks, now);
  await ctx.api.putObject(stateKey, JSON.stringify(state), 'application/json');
  ctx.log('state written', { chunks: chunks.length, units: emitted });
}

/** `only` and `sources` from the API's stored request. The API validated them; this checks again. */
async function readOptions(job: Job, ctx: JobContext): Promise<BackfillOptions> {
  // Fails closed: a request that can't be read must not fall back to the main pass and its full daily cap.
  const bytes = await ctx.api.getObject(`${jobPrefix(job.id)}request.json`);
  if (!bytes) throw new Error('affected-backfill: request.json is missing');
  let req: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed))
      throw new Error('not an object');
    req = parsed as Record<string, unknown>;
  } catch {
    throw new Error('affected-backfill: request.json does not parse');
  }
  if (req.only === undefined && req.sources === undefined) return {};
  if (req.only === 'recover') {
    const out: BackfillOptions = { only: 'recover' };
    if (req.sources !== undefined) {
      if (!Array.isArray(req.sources) || !req.sources.every((s) => typeof s === 'string'))
        throw new Error('affected-backfill: sources must be a list of ids');
      out.sources = req.sources as string[];
    }
    if (req.jobs !== undefined) {
      const j = req.jobs;
      if (
        j === null ||
        typeof j !== 'object' ||
        Array.isArray(j) ||
        !Object.values(j).every(
          (ids) => Array.isArray(ids) && ids.every((id) => typeof id === 'string' && JOB_ID_RE.test(id)),
        )
      )
        throw new Error('affected-backfill: jobs must map source ids to job ids');
      out.jobs = j as Record<string, string[]>;
    }
    if (req.dryRun !== undefined) {
      if (typeof req.dryRun !== 'boolean') throw new Error('affected-backfill: dryRun must be true or false');
      out.dryRun = req.dryRun;
    }
    if (req.dailyWriteCap !== undefined) {
      const cap = req.dailyWriteCap;
      if (
        typeof cap !== 'number' ||
        !Number.isSafeInteger(cap) ||
        cap < MIN_RECOVER_DAILY_CAP ||
        cap > MAX_RECOVER_DAILY_CAP
      )
        throw new Error('affected-backfill: dailyWriteCap is out of range');
      out.dailyWriteCap = cap;
    }
    if (req.meterAtStart !== undefined) {
      const m = req.meterAtStart;
      if (typeof m !== 'number' || !Number.isSafeInteger(m) || m < 0)
        throw new Error('affected-backfill: meterAtStart must be a whole number');
      out.meterAtStart = m;
    }
    if (req.steadyReserve !== undefined) {
      const r = req.steadyReserve;
      if (typeof r !== 'number' || !Number.isSafeInteger(r) || r < 0)
        throw new Error('affected-backfill: steadyReserve must be a whole number');
      out.steadyReserve = r;
    }
    return out;
  }
  if (req.only !== 'malicious') throw new Error('affected-backfill: only must be "malicious" or "recover"');
  const opts: BackfillOptions = { only: 'malicious' };
  if (req.sources !== undefined) {
    if (!Array.isArray(req.sources) || !req.sources.every((s) => typeof s === 'string'))
      throw new Error('affected-backfill: sources must be a list of ids');
    opts.sources = req.sources as string[];
  }
  return opts;
}

export const run = async (job: Job, ctx: JobContext, jobDeps: JobDeps = {}): Promise<void> => {
  const opts = await readOptions(job, ctx);
  if (opts.only === 'recover') {
    const { recover } = await import('./affected-recover.ts');
    // Requests from before ti-api stamped these keep the old behaviour: the shared 600k cap, no meter check.
    const limits = { ...DEFAULT_LIMITS, dailyWriteCap: opts.dailyWriteCap ?? RECOVER_DAILY_CAP };
    return recover(job, ctx, jobDeps, limits, {
      ...(opts.meterAtStart !== undefined ? { meterAtStart: opts.meterAtStart } : {}),
      ...(opts.steadyReserve !== undefined ? { steadyReserve: opts.steadyReserve } : {}),
      ...(opts.jobs ? { jobs: opts.jobs } : {}),
      ...(opts.sources ? { sources: opts.sources } : {}),
      ...(opts.dryRun !== undefined ? { dryRun: opts.dryRun } : {}),
    });
  }
  return backfill(job, ctx, jobDeps, DEFAULT_LIMITS, opts);
};
