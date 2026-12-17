/**
 * fix-commits-backfill: fills `fix_refs` (and so, through the loader, `fix_commits`) for every OSV and GitHub
 * Advisory record, old and new (SPEC fix-commits, part D).
 *
 * Input: OSV's bulk zips, `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`, one per
 * ecosystem in `LANGUAGE_ECOSYSTEMS`. They hold the OSV records and the GHSA records of that ecosystem, so the
 * job never asks GitHub for anything. Records are routed as the live parsers would: a `GHSA-*` record with
 * `database_specific.github_reviewed === true` goes to `github-advisory-db` (parser `osv-ghsa`), any other id to
 * `osv` (whose profile drops what it does not keep), `MAL-*` entries are skipped by name before they are
 * inflated, and a source whose licence does not allow ingesting is skipped. The lake is not used: it holds
 * records parsed before `fixes` existed.
 *
 * Network. The sandbox is created with a limit that reaches the MTI API and the GCS host alone
 * (`apps/api/src/lib/e2b.ts`). Before anything else the job fetches `https://github.com/` and
 * `https://1.1.1.1/`; if either answers it stops with `fix-commits-backfill: egress not restricted`.
 *
 * Order and writes. The keys of `vulns` (D1 holds the hot set) and every stored `fix_refs` row are paged through
 * the API. Pass `hot` sends records whose vuln key is in that set or that were published on or after
 * 2024-01-01; pass `rest` sends the others. (It walks every record: one the hot pass sent writes nothing, as its
 * stored rows match, and a record whose hotness changed between the passes is still sent.) Inside a pass, ecosystems in code-unit order, records in id order.
 * For each record: `fixRefRows`, then `fixRefWrites` against its stored rows (nothing when they match), then
 * inbox chunks at steady priority (the API gives a non-first-load job `steady`). The loader derives
 * `fix_commits`. Own daily cap `DAILY_WRITE_CAP` meter units (apart from affected-backfill's), and a run budget
 * of `RUN_BUDGET_MS`.
 *
 * What the cap counts. Every `fix_refs` row sent costs 2 units (`packageCost`), and the loader then derives
 * `fix_commits` rows (3 units each) from it. The job cannot see those, so it counts an estimate:
 * `DERIVED_UNITS_PER_ROW` (3) for every `fix_refs` upsert or delete it sends, as if each one made the loader write
 * one `fix_commits` row: 5 units a row in all. That is an estimate, not a bound. A derive writes at most one row
 * per distinct (vuln_key, repo, ref), and only rows whose content changed, so most rows cost less (two records
 * naming the same commit derive one row); a new commit can also change the confidence of the vuln's other rows
 * and re-send them, which this estimate does not count. The loader meters what it really writes (`reserveWrites`),
 * so the shared D1 budget holds either way; the cap only keeps this job to its share. `writes`,
 * `writesToday`, `remainingEstimate` and the state's `writes` all include the estimate; `derivedUnits` in
 * `counts.json` is the part of `writes` that is estimate.
 *
 * Runbook
 * 1. Deploy SPEC parts A and B to staging first, so ongoing runs and this job share one write path.
 * 2. Dry run: `POST /internal/jobs { kind: 'fix-commits-backfill', reason, dryRun: true }`
 *    (`pnpm --filter @ti/e2b-jobs start-job -- --api <origin> --kind fix-commits-backfill --dry-run`).
 *    It reads and counts, writes `jobs/<id>/counts.json` (and the empty inbox manifest every job ends with),
 *    and never touches the state. Read `records`, `refsByKind`, `skipped`, `byPass`, `remainingEstimate` and
 *    `confidenceSince2024` (CVEs published since 2024 by best confidence; compare with the prototype).
 * 3. Fill: start it without `dryRun`, once a day, until `counts.json` says `pass: 'done'`. A second start on the
 *    same UTC day uses only the rest of that day's cap. Avoid days a first-load or affected-backfill is loading:
 *    the D1 write budget is shared.
 * 4. Check staging: `SELECT confidence, COUNT(*) FROM fix_commits GROUP BY confidence` (SPEC AC 17).
 * 5. Re-running after `done` does nothing. To run the whole walk again (records changed upstream), delete
 *    `lake/state/fix-commits-backfill/state.json`; records whose stored rows match write nothing.
 * 6. Rounds. The state names the round of the walk it belongs to (`round`; a state without one is round 1). When
 *    `WALK_ROUND` is above the stored round, the next run starts the walk again from the top, once, and keeps the
 *    day's spend. Round 2 fills `fix_refs.cves` for the rows stored before migration 0007 (NULL there): every such
 *    row differs from the row the parser gives now, so it is upserted, and the loader's derive then recomputes
 *    `fix_commits.own_record` (guard (a)) for its vuln. Rows that already match write nothing. Start it as in step 3,
 *    once a day, until `pass: 'done'`. Why the bulk zips and not R2: the lake holds parsed records, which keep no
 *    aliases (the CVE count needs them), and `raw/` holds only the collector's incremental runs; the history came
 *    from these zips, which were never stored. The zips are OSV's, on GCS, never GitHub.
 *
 * Progress and recovery. Each inbox chunk is uploaded as soon as it holds 500 rows, during the walk, so memory
 * holds one chunk and the end of a run uploads one chunk at most. At the end the run writes the manifest, then
 * `counts.json`, then the state, and logs `state written`. The state is written once, at the end, not after each
 * chunk as SPEC D first said, because of how the job API queues: ti-api reads one manifest per job
 * (`inbox/<id>/manifest.json`) and queues its chunks only on `complete`, which the runner sends after this
 * function returns; a job that fails or times out queues nothing. A state written mid-run would point past
 * chunks that are then never queued if the run dies later. So a run that dies before `state written` loses its
 * time but no rows: the state still points where it did, and the next run walks the same records again. If a run
 * fails after `state written` but its chunks were not queued (`complete` failed), set that ecosystem's `after` in
 * the state back to the run's logged `from` (and `pass` back if it moved). Every write is an upsert or delete by
 * primary key, so sending a record twice is harmless.
 * Rollback: stop starting the job and delete `lake/state/fix-commits-backfill/`.
 */
import { rm } from 'node:fs/promises';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { deriveFixCommits, type FixConfidence, type FixRefRow } from '@ti/core/fix-commits';
import { isCve, normaliseId } from '@ti/core/ids';
import {
  type InboxChunkRef,
  type InboxManifest,
  type InboxRow,
  inboxChunkKey,
  inboxManifestKey,
  MAX_ROWS_PER_CHUNK,
} from '@ti/core/inbox';
import { canIngest } from '@ti/core/licence';
import { jobPrefix } from '@ti/core/r2-keys';
import { type AdvisoryRecord, FIX_KINDS, type FixKind, type ParsedRecord } from '@ti/core/types';
import { packageCost } from '@ti/linker/affected';
import { fixRefRows, fixRefWrites } from '@ti/linker/fixes';
import { isAdvisoryRecord } from '@ti/linker/kinds';
import { emptySkips, type FixSkips, fixesOf } from '@ti/parsers/fixes';
import { loadParser, type ParserModule } from '@ti/parsers/load';
import { LANGUAGE_ECOSYSTEMS } from '@ti/parsers/osv';
import { SOURCE_BY_ID, type SourceConfig } from '@ti/sources/registry';
import { download } from '../lib/download.ts';
import { checkEgress, EGRESS_PROBE, GITHUB_PROBE } from '../lib/egress.ts';
import { withScratch } from '../lib/work.ts';
import { openZip, type ZipEntry, type ZipFile } from '../lib/zip.ts';
import type { Job, JobContext, JobDeps } from '../types.ts';

const JOB = 'fix-commits-backfill';
export const DAILY_WRITE_CAP = 300_000;
/**
 * Estimated meter units of the `fix_commits` writes the loader derives, per `fix_refs` row sent: one row at 3 units
 * (row + 2 indexes, SPEC B). See "What the cap counts" above.
 */
export const DERIVED_UNITS_PER_ROW = 3;
/** Units a batch of `fix_refs` writes counts against the cap: their own cost plus the derived estimate. */
export const writeUnits = (writes: readonly InboxRow[]): number =>
  packageCost(writes) + DERIVED_UNITS_PER_ROW * writes.length;
export const RUN_BUDGET_MS = 40 * 60 * 1000;
export const STATE_KEY = 'lake/state/fix-commits-backfill/state.json';
/** The walk round this code runs (runbook step 6). A stored state of a lower round starts the walk again, once. */
export const WALK_ROUND = 2;
export const BULK_BASE = 'https://osv-vulnerabilities.storage.googleapis.com/';
/** Records published on or after this day go in the hot pass whatever their vuln key. */
export const HOT_SINCE = '2024-01-01';
/** Probed before anything else; any answer stops the job. */
export const EGRESS_PROBES: readonly string[] = [GITHUB_PROBE, EGRESS_PROBE];
/** Every ecosystem the `osv` source keeps, in code-unit order (the walk order). */
export const ECOSYSTEMS: readonly string[] = [...LANGUAGE_ECOSYSTEMS].sort((a, b) => cmp(a, b));
export type FixSourceId = 'github-advisory-db' | 'osv';
const FIX_SOURCE_IDS: readonly FixSourceId[] = ['github-advisory-db', 'osv'];

export const zipUrl = (ecosystem: string): string => `${BULK_BASE}${encodeURIComponent(ecosystem)}/all.zip`;

export type Pass = 'hot' | 'rest' | 'done';
export interface EcosystemState {
  /** The last id (normalised) of this pass whose rows were queued, or null at the start of a pass. */
  after: string | null;
  done: boolean;
  records: number;
  refs: number;
  writes: number;
}
export interface BackfillState {
  v: 1;
  /** The walk round (runbook step 6). Absent in states written before rounds: read as 1. */
  round: number;
  day: string;
  writesToday: number;
  pass: Pass;
  ecosystems: Record<string, EcosystemState>;
}
export interface BackfillLimits {
  dailyWriteCap: number;
  runBudgetMs: number;
}
const DEFAULT_LIMITS: BackfillLimits = { dailyWriteCap: DAILY_WRITE_CAP, runBudgetMs: RUN_BUDGET_MS };
export interface BackfillOptions {
  dryRun?: boolean;
}

export interface EcosystemCounts {
  /** `.json` entries in the zip. */
  entries: number;
  /** `MAL-*` entries, skipped by name. */
  mal: number;
  records: number;
  recordsWithFixes: number;
  refs: number;
  /** Meter units sent, derived estimate included (a dry run: units it would send). */
  writes: number;
  /** Parsed but not kept: unreviewed GHSA, a profile that drops the id, a source that may not ingest. */
  dropped: number;
  parseFailures: number;
  /** The zip answered 404. */
  missing: boolean;
}
export interface ConfidenceSplit {
  high: number;
  medium: number;
  low: number;
  prOnly: number;
}
export interface BackfillCounts {
  jobId: string;
  createdAt: string;
  dryRun: boolean;
  dailyWriteCap: number;
  records: number;
  recordsWithFixes: number;
  refsByKind: Record<FixKind, number>;
  skipped: FixSkips;
  byEcosystem: Record<string, EcosystemCounts>;
  /** A dry run splits its records and units by the pass they would go in. */
  byPass: { hot: { records: number; writes: number }; rest: { records: number; writes: number } };
  /** The state's pass after this run (a dry run: as it was). */
  pass: Pass;
  writes: number;
  /** Of `writes`: the estimate for the `fix_commits` rows the loader derives (`DERIVED_UNITS_PER_ROW` a row). */
  derivedUnits: number;
  writesToday: number;
  /** Units and days left. A dry run knows them; a write run only when it reached `done` (0), else null. */
  remainingEstimate: { units: number | null; days: number | null };
  /** Dry run only: CVEs published since HOT_SINCE, by the best confidence their rows would get. */
  confidenceSince2024?: ConfidenceSplit;
  /** False when the run stopped at its time budget before walking everything it meant to. */
  complete: boolean;
}

const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;
const isDay = (v: unknown): v is string => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v);
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Checks every field by hand (the sandbox package has no zod). Throws on anything unexpected. */
export function parseState(bytes: Uint8Array): BackfillState {
  const bad = (why: string): never => {
    throw new Error(`${JOB}: malformed state (${why})`);
  };
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return bad('not JSON');
  }
  if (!isObj(raw)) return bad('not an object');
  if (raw.v !== 1) bad('v');
  // A round above this code's comes from newer code: fail closed rather than walk under an older round.
  const round = raw.round === undefined ? 1 : raw.round;
  if (!isInt(round) || (round as number) < 1 || (round as number) > WALK_ROUND) bad('round');
  if (!isDay(raw.day)) bad('day');
  if (!isInt(raw.writesToday)) bad('writesToday');
  if (raw.pass !== 'hot' && raw.pass !== 'rest' && raw.pass !== 'done') bad('pass');
  if (!isObj(raw.ecosystems)) bad('ecosystems');
  const ecosystems: Record<string, EcosystemState> = {};
  for (const [eco, s] of Object.entries(raw.ecosystems as Record<string, unknown>)) {
    if (!LANGUAGE_ECOSYSTEMS.has(eco)) bad(`unknown ecosystem ${eco.slice(0, 40)}`);
    if (!isObj(s)) return bad(`ecosystem ${eco}`);
    if (s.after !== null && (typeof s.after !== 'string' || s.after === '')) bad(`${eco}.after`);
    if (typeof s.done !== 'boolean') bad(`${eco}.done`);
    if (!isInt(s.records) || !isInt(s.refs) || !isInt(s.writes)) bad(`${eco} counters`);
    ecosystems[eco] = {
      after: s.after as string | null,
      done: s.done as boolean,
      records: s.records as number,
      refs: s.refs as number,
      writes: s.writes as number,
    };
  }
  return {
    v: 1,
    round: round as number,
    day: raw.day as string,
    writesToday: raw.writesToday as number,
    pass: raw.pass as Pass,
    ecosystems,
  };
}

const freshEcosystem = (): EcosystemState => ({ after: null, done: false, records: 0, refs: 0, writes: 0 });
const freshCounts = (): EcosystemCounts => ({
  entries: 0,
  mal: 0,
  records: 0,
  recordsWithFixes: 0,
  refs: 0,
  writes: 0,
  dropped: 0,
  parseFailures: 0,
  missing: false,
});

/**
 * The MTI source a bulk-zip record belongs to, as the live pipeline routes it: reviewed GHSA to
 * `github-advisory-db`, any other id but MAL- to `osv` (whose parser profile still decides what it keeps).
 * Null: dropped.
 */
export function routeOf(osv: unknown): FixSourceId | null {
  if (!isObj(osv) || typeof osv.id !== 'string') return null;
  const id = osv.id.trim();
  if (id === '' || id.startsWith('MAL-')) return null;
  if (id.startsWith('GHSA-')) {
    const db = osv.database_specific;
    return isObj(db) && db.github_reviewed === true ? 'github-advisory-db' : null;
  }
  return 'osv';
}

/** The parser of each fix source whose licence allows ingesting. A source missing here is skipped. */
export async function fixParsers(
  registry: ReadonlyMap<string, SourceConfig> = SOURCE_BY_ID,
): Promise<Map<FixSourceId, ParserModule>> {
  const out = new Map<FixSourceId, ParserModule>();
  for (const id of FIX_SOURCE_IDS) {
    const source = registry.get(id);
    if (!source?.parser || !canIngest(source.licence)) continue;
    out.set(id, await loadParser(source.parser));
  }
  return out;
}

/** The record id a zip entry is named after (`PYSEC-2021-1.json` → `PYSEC-2021-1`), or null for other entries. */
export function entryId(name: string): string | null {
  const base = name.slice(name.lastIndexOf('/') + 1);
  if (!base.endsWith('.json') || base.length <= 5) return null;
  return base.slice(0, -5);
}

interface Item {
  id: string; // normalised, the walk key
  raw: string; // as named in the zip
  entry: ZipEntry;
}

/** The zip's record entries after `after`, in id order, MAL- entries left out (counted, never inflated). */
function itemsOf(zip: ZipFile, after: string | null, c: EcosystemCounts): Item[] {
  const items: Item[] = [];
  for (const entry of zip.entries) {
    const raw = entryId(entry.name);
    if (raw === null) continue;
    c.entries++;
    if (raw.startsWith('MAL-')) {
      c.mal++;
      continue;
    }
    const id = normaliseId(raw);
    if (after !== null && cmp(id, after) <= 0) continue;
    items.push({ id, raw, entry });
  }
  return items.sort((a, b) => cmp(a.id, b.id));
}

interface Parsed {
  key: string; // source + NUL + source id
  osv: Record<string, unknown>;
  advisory: AdvisoryRecord;
  rows: FixRefRow[];
  hot: boolean;
}

type View = Map<string, readonly object[]>;

const recordKey = (source: string, sourceId: string) => `${source}\u0000${normaliseId(sourceId)}`;

export async function backfill(
  job: Job,
  ctx: JobContext,
  jobDeps: JobDeps = {},
  limits: BackfillLimits = DEFAULT_LIMITS,
  opts: BackfillOptions = {},
  registry: ReadonlyMap<string, SourceConfig> = SOURCE_BY_ID,
): Promise<void> {
  const now = jobDeps.now ?? (() => new Date());
  const dry = opts.dryRun === true;
  // 1. Egress: GitHub and the open internet must not answer.
  await checkEgress(JOB, jobDeps, EGRESS_PROBES);

  // 2. State and clock.
  const started = now().getTime();
  const overBudget = () => now().getTime() - started >= limits.runBudgetMs;
  const today = now().toISOString().slice(0, 10);
  const storedState = await ctx.api.getObject(STATE_KEY);
  const state: BackfillState = storedState
    ? parseState(storedState)
    : { v: 1, round: WALK_ROUND, day: today, writesToday: 0, pass: 'hot', ecosystems: {} };
  if (state.day !== today) {
    state.day = today;
    state.writesToday = 0;
  }
  if (state.round < WALK_ROUND) {
    // A new round walks every record again from the top (runbook step 6). The day's spend is kept.
    ctx.log('new round', { from: state.round, to: WALK_ROUND, pass: state.pass });
    state.round = WALK_ROUND;
    state.pass = 'hot';
    state.ecosystems = {};
  }
  const parsers = await fixParsers(registry);

  // 3. The hot set, and every stored fix_refs row by its record.
  const hotKeys = new Set<string>();
  for await (const row of ctx.api.allRows('vulns'))
    if (typeof row.key === 'string') hotKeys.add(normaliseId(row.key));
  const view: View = new Map();
  let storedRows = 0;
  for await (const row of ctx.api.allRows('fix_refs')) {
    if (typeof row.source !== 'string' || typeof row.source_id !== 'string') continue;
    const k = recordKey(row.source, row.source_id);
    view.set(k, [...(view.get(k) ?? []), row]);
    storedRows++;
  }
  ctx.log('read', { hot: hotKeys.size, storedRefs: storedRows, dryRun: dry, pass: state.pass });

  const counts: BackfillCounts = {
    jobId: job.id,
    createdAt: now().toISOString(),
    dryRun: dry,
    dailyWriteCap: limits.dailyWriteCap,
    records: 0,
    recordsWithFixes: 0,
    refsByKind: Object.fromEntries(FIX_KINDS.map((k) => [k, 0])) as Record<FixKind, number>,
    skipped: emptySkips(),
    byEcosystem: {},
    byPass: { hot: { records: 0, writes: 0 }, rest: { records: 0, writes: 0 } },
    pass: state.pass,
    writes: 0,
    derivedUnits: 0,
    writesToday: state.writesToday,
    remainingEstimate: { units: null, days: null },
    complete: true,
  };
  const ecoCounts = (eco: string): EcosystemCounts => {
    counts.byEcosystem[eco] ??= freshCounts();
    return counts.byEcosystem[eco] as EcosystemCounts;
  };

  /** Reads, routes and parses one entry. Null when it is not a record this job keeps (counted). */
  const parseItem = (zip: ZipFile, eco: string, item: Item, c: EcosystemCounts): Parsed | null => {
    const bytes = zip.read(item.entry); // a broken archive fails the run with a clear error
    let osv: unknown;
    try {
      osv = JSON.parse(bytes.toString('utf8'));
    } catch {
      c.parseFailures++;
      return null;
    }
    const source = routeOf(osv);
    const parser = source ? parsers.get(source) : undefined;
    if (!source || !parser) {
      c.dropped++;
      return null;
    }
    let records: ParsedRecord[];
    try {
      // The shape the live `osv` change-list hands its parser: the ecosystem comes from the ref.
      const parsed = parser.parse({ ref: `${eco}/${item.raw}`, text: osv });
      records = Array.isArray(parsed) ? parsed : parsed.records;
    } catch {
      c.parseFailures++;
      return null;
    }
    const advisory = records.find((r): r is AdvisoryRecord => isAdvisoryRecord(r) && r.source === source);
    if (!advisory) {
      c.dropped++;
      return null;
    }
    const rows = fixRefRows(advisory);
    const vulnKey = normaliseId(advisory.vulnKey ?? advisory.sourceId);
    const hot = hotKeys.has(vulnKey) || (advisory.published ?? '') >= HOT_SINCE;
    return {
      key: recordKey(advisory.source, advisory.sourceId),
      osv: osv as Record<string, unknown>,
      advisory,
      rows,
      hot,
    };
  };

  // A record in two zips (a GHSA naming two ecosystems) is counted once.
  const seen = new Set<string>();
  const tally = (p: Parsed, c: EcosystemCounts) => {
    if (seen.has(p.key)) return;
    seen.add(p.key);
    // Skips are counted here, not by the parser: they are not part of a parsed record.
    if (p.advisory.status === 'active' && p.advisory.malicious !== true) fixesOf(p.osv, counts.skipped);
    counts.records++;
    c.records++;
    if (p.rows.length > 0) {
      counts.recordsWithFixes++;
      c.recordsWithFixes++;
    }
    c.refs += p.rows.length;
    for (const r of p.rows) counts.refsByKind[r.kind]++;
  };

  /** Downloads one ecosystem's zip into `dir`. Null when the bucket has none (404). */
  const fetchZip = async (dir: string, eco: string): Promise<string | null> => {
    const dest = join(dir, `${ECOSYSTEMS.indexOf(eco)}.zip`);
    try {
      await download(zipUrl(eco), dest, {
        gunzip: false,
        ...(jobDeps.fetch ? { fetch: jobDeps.fetch } : {}),
        ...(jobDeps.sleep ? { sleep: jobDeps.sleep } : {}),
      });
    } catch (err) {
      if (err instanceof Error && err.message === 'download refused: status 404') {
        ecoCounts(eco).missing = true;
        ctx.log('zip missing', { ecosystem: eco });
        return null;
      }
      throw err;
    }
    return dest;
  };

  // Chunks go up as they fill (see "Progress and recovery"): memory holds one chunk, and the end of a run has at
  // most one chunk left to upload. Keys are numbered in order, as the API's manifest check requires.
  const uploaded: InboxChunkRef[] = [];
  let current: InboxRow[] = [];
  const upload = async () => {
    if (current.length === 0) return;
    const rows = current;
    current = [];
    const key = inboxChunkKey(job.id, uploaded.length);
    const body = gzipSync(`${rows.map((r) => JSON.stringify(r)).join('\n')}\n`);
    await ctx.api.putObject(key, body, 'application/gzip');
    uploaded.push({ key, rows: rows.length });
  };
  const queue = async (rows: InboxRow[]) => {
    if (current.length + rows.length > MAX_ROWS_PER_CHUNK) await upload();
    // A record never has more rows than a chunk holds in practice (50 fixes plus stale deletes); split if so.
    for (let i = 0; i < rows.length; i += MAX_ROWS_PER_CHUNK) {
      current.push(...rows.slice(i, i + MAX_ROWS_PER_CHUNK));
      if (current.length >= MAX_ROWS_PER_CHUNK) await upload();
    }
  };

  await withScratch(job.id, async (dir) => {
    if (dry) {
      // 4. Dry run: one walk over everything, both passes counted, nothing sent, the state untouched.
      for (const eco of ECOSYSTEMS) {
        if (overBudget()) {
          counts.complete = false;
          break;
        }
        const c = ecoCounts(eco);
        const path = await fetchZip(dir, eco);
        if (!path) continue;
        const zip = openZip(path);
        try {
          for (const item of itemsOf(zip, null, c)) {
            if (overBudget()) {
              counts.complete = false;
              break;
            }
            const p = parseItem(zip, eco, item, c);
            if (!p) continue;
            const first = !seen.has(p.key);
            tally(p, c);
            const writes = fixRefWrites(p.rows, view.get(p.key) ?? []);
            const units = writeUnits(writes);
            view.set(p.key, p.rows);
            c.writes += units;
            counts.writes += units;
            counts.derivedUnits += DERIVED_UNITS_PER_ROW * writes.length;
            const pass = counts.byPass[p.hot ? 'hot' : 'rest'];
            if (first) pass.records++;
            pass.writes += units;
          }
        } finally {
          zip.close();
          await rm(path, { force: true });
        }
        ctx.log('counted', { ecosystem: eco, records: c.records, refs: c.refs, units: c.writes });
        if (!counts.complete) break;
      }
      counts.remainingEstimate = {
        units: counts.writes,
        days: Math.ceil(counts.writes / limits.dailyWriteCap),
      };
      counts.confidenceSince2024 = confidenceSplit(view, now().toISOString());
      return;
    }

    // 5. Write run: the current pass, then the next, until the cap or the time budget stops it.
    let remaining = Math.max(0, limits.dailyWriteCap - state.writesToday);
    // Today's cap is spent: download nothing, change nothing, report.
    let stopped = remaining === 0;
    // Entry, MAL, dropped and parse-failure counts come from an ecosystem's first walk in this run only.
    const walked = new Set<string>();
    while (!stopped && state.pass !== 'done') {
      const pass = state.pass;
      for (const eco of ECOSYSTEMS) {
        state.ecosystems[eco] ??= freshEcosystem();
        const mine = state.ecosystems[eco] as EcosystemState;
        if (mine.done) continue;
        if (overBudget()) {
          stopped = true;
          counts.complete = false;
          break;
        }
        const c = ecoCounts(eco);
        const once = walked.has(eco) ? freshCounts() : c;
        walked.add(eco);
        const from = mine.after;
        const path = await fetchZip(dir, eco);
        let finished = true;
        let records = 0;
        let refs = 0;
        let units = 0;
        if (path) {
          const zip = openZip(path);
          try {
            for (const item of itemsOf(zip, mine.after, once)) {
              if (overBudget()) {
                finished = false;
                counts.complete = false;
                break;
              }
              const p = parseItem(zip, eco, item, once);
              // The rest pass walks every record: one sent in the hot pass writes nothing now (its stored
              // rows match), and one whose hotness changed between the passes is not missed.
              if (p && (pass === 'rest' || p.hot)) {
                const writes = fixRefWrites(p.rows, view.get(p.key) ?? []);
                const cost = writeUnits(writes);
                if (cost > remaining) {
                  finished = false;
                  break;
                }
                if (!seen.has(p.key) && (pass === 'hot' || !p.hot || writes.length > 0)) {
                  tally(p, c);
                  records++;
                  refs += p.rows.length;
                }
                if (writes.length > 0) await queue(writes);
                view.set(p.key, p.rows);
                counts.derivedUnits += DERIVED_UNITS_PER_ROW * writes.length;
                remaining -= cost;
                units += cost;
              }
              mine.after = item.id;
            }
          } finally {
            zip.close();
            await rm(path, { force: true });
          }
        }
        c.writes += units;
        counts.writes += units;
        mine.records += records;
        mine.refs += refs;
        mine.writes += units;
        if (finished) mine.done = true;
        else stopped = true;
        ctx.log('ecosystem', {
          ecosystem: eco,
          pass,
          from,
          to: mine.after,
          records,
          refs,
          units,
          done: finished,
        });
        if (stopped) break;
      }
      if (stopped) break;
      // Every ecosystem finished this pass: the next one starts each ecosystem from its first id.
      if (pass === 'hot') {
        state.pass = 'rest';
        for (const s of Object.values(state.ecosystems)) {
          s.after = null;
          s.done = false;
        }
      } else state.pass = 'done';
      ctx.log('pass', { finished: pass, next: state.pass });
    }
    // The last, partly filled chunk, inside the scratch scope so a failure here leaves no state either.
    await upload();
  });

  // 6. The manifest (every chunk is up), then counts, then the state.
  if (!dry) {
    state.writesToday += counts.writes;
    counts.pass = state.pass;
    counts.writesToday = state.writesToday;
    if (state.pass === 'done') counts.remainingEstimate = { units: 0, days: 0 };
  }
  const manifest: InboxManifest = { jobId: job.id, createdAt: now().toISOString(), chunks: uploaded };
  await ctx.api.putObject(inboxManifestKey(job.id), JSON.stringify(manifest), 'application/json');
  await ctx.api.putObject(`jobs/${job.id}/counts.json`, JSON.stringify(counts), 'application/json');
  if (dry) {
    ctx.log('counted', { records: counts.records, units: counts.writes, complete: counts.complete });
    return;
  }
  await ctx.api.putObject(STATE_KEY, JSON.stringify(state), 'application/json');
  ctx.log('state written', { chunks: uploaded.length, units: counts.writes, pass: state.pass });
}

/**
 * CVEs whose earliest record was published on or after HOT_SINCE, by the best confidence `deriveFixCommits` would
 * give their commit rows; `prOnly` when they would have only PR rows.
 */
export function confidenceSplit(view: View, now: string): ConfidenceSplit {
  const byVuln = new Map<string, FixRefRow[]>();
  for (const rows of view.values())
    for (const r of rows as readonly FixRefRow[]) {
      if (typeof r.vuln_key !== 'string' || !isCve(r.vuln_key)) continue;
      byVuln.set(r.vuln_key, [...(byVuln.get(r.vuln_key) ?? []), r]);
    }
  const out: ConfidenceSplit = { high: 0, medium: 0, low: 0, prOnly: 0 };
  for (const [vulnKey, refs] of byVuln) {
    const dates = refs.flatMap((r) => (typeof r.published === 'string' ? [r.published] : [])).sort(cmp);
    if (!dates[0] || dates[0] < HOT_SINCE) continue;
    const plan = deriveFixCommits(vulnKey, refs, [], now);
    const commits = plan.upserts.filter((u) => u.sha !== null);
    if (commits.length === 0) {
      if (plan.upserts.length > 0) out.prOnly++;
      continue;
    }
    const best: FixConfidence = commits.some((u) => u.confidence === 'high')
      ? 'high'
      : commits.some((u) => u.confidence === 'medium')
        ? 'medium'
        : 'low';
    out[best]++;
  }
  return out;
}

/** `dryRun` from the API's stored request. The API validated it; this checks again and fails closed. */
export async function readOptions(job: Job, ctx: JobContext): Promise<BackfillOptions> {
  const bytes = await ctx.api.getObject(`${jobPrefix(job.id)}request.json`);
  if (!bytes) throw new Error(`${JOB}: request.json is missing`);
  let req: unknown;
  try {
    req = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new Error(`${JOB}: request.json does not parse`);
  }
  if (!isObj(req)) throw new Error(`${JOB}: request.json does not parse`);
  if (req.dryRun === undefined) return {};
  if (typeof req.dryRun !== 'boolean') throw new Error(`${JOB}: dryRun must be true or false`);
  return { dryRun: req.dryRun };
}

export const run = async (job: Job, ctx: JobContext, jobDeps: JobDeps = {}): Promise<void> =>
  backfill(job, ctx, jobDeps, DEFAULT_LIMITS, await readOptions(job, ctx));
