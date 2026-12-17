/**
 * fix-commits-backfill-cve: fills `fix_refs` (and so, through the loader, `fix_commits`) from the CVE sources
 * (SPEC fix-sources-cve, part D): the Linux kernel CNA's git ranges (origin `cna_git`) and NVD's `Patch`-tagged
 * commit and PR links (origin `patch_ref`).
 *
 * Inputs, neither on GitHub:
 * - The kernel CNA's records, `https://git.kernel.org/pub/scm/linux/security/vulns.git/snapshot/vulns-master.tar.gz`
 *   (files `<top>/cve/published/<year>/CVE-*.json`, CVE JSON 5, parsed with `cve-json5` as source `cve-list`).
 *   Those files carry no `datePublished`/`dateUpdated` (cvelistV5 adds them on publication), so the job takes
 *   each CVE's `published` and `lastModified` from NVD; a kernel CVE NVD does not have yet is skipped (`noDate`)
 *   and arrives later through the 3-hourly `cve-list` run.
 * - NVD's yearly feeds, `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz`, 2002 to the current
 *   year, parsed with `nvd`. A feed is read as a stream, one CVE at a time (2024 alone is 295 MB of JSON).
 * Non-kernel CVE List records are not backfilled: that needs the cvelistV5 archive, which is on GitHub.
 *
 * Network. The sandbox may reach the MTI API, `git.kernel.org` and `nvd.nist.gov` alone
 * (`apps/api/src/lib/e2b.ts`). Before anything else the job fetches `https://github.com/` and `https://1.1.1.1/`;
 * if either answers it stops with `fix-commits-backfill-cve: egress not restricted`.
 *
 * Order and writes. Every run reads every input and keeps the records that carry fixes, keyed
 * `<source> NUL <CVE id>`, sorted in code-unit order (all `cve-list` records, then all `nvd` ones). It walks
 * them after the state's `after`, sending `fixRefWrites` against the stored rows (nothing when they match), until
 * the daily cap or the run budget stops it. Same cap arithmetic as `fix-commits-backfill` (`writeUnits`), with 4
 * derived units a row instead of 3 (the origin index), its own state and its own day count. Stale rows of a record no input names any more are left alone (as in
 * `fix-commits-backfill`).
 *
 * Runbook
 * 1. Deploy the parsers and migration 0007 to staging first.
 * 2. Dry run: `pnpm --filter @ti/e2b-jobs start-job -- --api <origin> --kind fix-commits-backfill-cve --dry-run`.
 *    It reads and counts, writes `jobs/<id>/counts.json` and the empty inbox manifest, never the state. Read
 *    `records`, `recordsWithFixes`, `refsByOrigin`, `noDate`, `remainingEstimate` and `derivedSince2024`.
 * 3. Fill: start it without `--dry-run` once a day until `counts.json` says `done: true`.
 * 4. Check staging: `SELECT origin, confidence, COUNT(*) FROM fix_commits GROUP BY 1, 2`.
 * 5. To walk again, delete `lake/state/fix-commits-backfill-cve/state.json`; rows that match write nothing.
 *
 * Progress and recovery: as `fix-commits-backfill`. Chunks go up as they fill; the manifest, `counts.json` and
 * the state are written once, at the end; a run that dies before `state written` queues nothing and the next run
 * walks the same records again.
 * Rollback: stop starting the job and delete `lake/state/fix-commits-backfill-cve/`.
 */
import { createReadStream } from 'node:fs';
import { rm } from 'node:fs/promises';
import { join } from 'node:path';
import { createGunzip, gzipSync } from 'node:zlib';
import {
  deriveFixCommits,
  type FixCommitRow,
  type FixConfidence,
  type FixOrigin,
  type FixRefRow,
} from '@ti/core/fix-commits';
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
import { type AdvisoryRecord, FIX_KINDS, type FixKind, type ParsedRecord } from '@ti/core/types';
import { packageCost } from '@ti/linker/affected';
import { fixRefRows, fixRefWrites } from '@ti/linker/fixes';
import { isAdvisoryRecord } from '@ti/linker/kinds';
import { cveFixesOf, emptySkips, type FixSkips, patchFixesOf } from '@ti/parsers/fixes';
import { loadParser, type ParserModule } from '@ti/parsers/load';
import { SOURCE_BY_ID, type SourceConfig } from '@ti/sources/registry';
import { download } from '../lib/download.ts';
import { checkEgress, EGRESS_PROBE, GITHUB_PROBE } from '../lib/egress.ts';
import { readTarGz } from '../lib/tar.ts';
import { withScratch } from '../lib/work.ts';
import type { Job, JobContext, JobDeps } from '../types.ts';
import { readOptions } from './fix-commits-backfill.ts';

const JOB = 'fix-commits-backfill-cve';
export const DAILY_WRITE_CAP = 300_000;
/**
 * Estimated meter units of the `fix_commits` row the loader derives per `fix_refs` row sent: row + 3 indexes
 * since migration 0007 added `fix_commits_by_origin` (`fix-commits-backfill` predates it and counts 3).
 */
export const DERIVED_UNITS_PER_ROW = 4;
export const writeUnits = (writes: readonly InboxRow[]): number =>
  packageCost(writes) + DERIVED_UNITS_PER_ROW * writes.length;
export const RUN_BUDGET_MS = 40 * 60 * 1000;
export const STATE_KEY = 'lake/state/fix-commits-backfill-cve/state.json';
export const KERNEL_SNAPSHOT =
  'https://git.kernel.org/pub/scm/linux/security/vulns.git/snapshot/vulns-master.tar.gz';
export const NVD_FEED_BASE = 'https://nvd.nist.gov/feeds/json/cve/2.0/';
export const FIRST_NVD_YEAR = 2002;
export const HOT_SINCE = '2024-01-01';
export const EGRESS_PROBES: readonly string[] = [GITHUB_PROBE, EGRESS_PROBE];
export const nvdFeedUrl = (year: number): string => `${NVD_FEED_BASE}nvdcve-2.0-${year}.json.gz`;
/** `<top>/cve/published/<year>/CVE-<id>.json` in the snapshot. */
const KERNEL_PATH = /^[^/]+\/cve\/published\/\d{4}\/CVE-\d{4}-\d{4,}\.json$/;
export type CveFixSource = 'cve-list' | 'nvd';
const SOURCES: readonly CveFixSource[] = ['cve-list', 'nvd'];

export interface CveBackfillState {
  v: 1;
  day: string;
  writesToday: number;
  /** The last record key (`<source> NUL <id>`) whose rows were queued, or null at the start. */
  after: string | null;
  done: boolean;
}
export interface CveBackfillLimits {
  dailyWriteCap: number;
  runBudgetMs: number;
  /** The last NVD feed year; defaults to the current UTC year. */
  lastYear?: number;
}
const DEFAULT_LIMITS: CveBackfillLimits = { dailyWriteCap: DAILY_WRITE_CAP, runBudgetMs: RUN_BUDGET_MS };
export interface SourceCounts {
  /** Kernel: `.json` record files. NVD: CVE entries in the feeds. */
  records: number;
  recordsWithFixes: number;
  refsByKind: Record<FixKind, number>;
  skipped: FixSkips;
  parseFailures: number;
  /** Parsed but not kept: rejected, or a licence that may not ingest. */
  dropped: number;
}
export type OriginSplit = Record<FixOrigin, Record<FixConfidence, number>>;
/** The same rows by grade (docs/fix-commits.md, "Grades"); `bisected` counts rows labelled OSS-Fuzz bisected. */
export interface GradeSplit {
  gold: number;
  silver: number;
  ungraded: number;
  bisected: number;
}
export interface CveBackfillCounts {
  jobId: string;
  createdAt: string;
  dryRun: boolean;
  dailyWriteCap: number;
  bySource: Record<CveFixSource, SourceCounts>;
  /** Kernel CVEs NVD has no dates for: skipped this run. */
  noDate: number;
  /** NVD feed years that answered 404 (a year not published yet). */
  missingYears: number[];
  records: number;
  recordsWithFixes: number;
  writes: number;
  derivedUnits: number;
  writesToday: number;
  done: boolean;
  remainingEstimate: { units: number | null; days: number | null };
  /**
   * Dry run only: `fix_commits` rows of CVEs published since HOT_SINCE, by origin and confidence, derived with the
   * stored advisory rows, as the loader would after the fill.
   */
  derivedSince2024?: OriginSplit;
  /** Dry run only: the same rows by grade. */
  gradesSince2024?: GradeSplit;
  complete: boolean;
}
export interface CveBackfillOptions {
  dryRun?: boolean;
}

const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const recordKey = (source: string, sourceId: string) => `${source}\u0000${normaliseId(sourceId)}`;

/** `<cve-list|nvd> NUL <CVE id>`, the only shape a stored `after` may have. */
function validAfter(v: unknown): boolean {
  if (typeof v !== 'string') return false;
  const [source, id, extra] = v.split('\u0000');
  return (
    extra === undefined && (source === 'cve-list' || source === 'nvd') && /^CVE-\d{4}-\d+$/.test(id ?? '')
  );
}

/** Checks every field by hand (the sandbox package has no zod). Throws on anything unexpected. */
export function parseState(bytes: Uint8Array): CveBackfillState {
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
  if (typeof raw.day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(raw.day)) bad('day');
  if (!isInt(raw.writesToday)) bad('writesToday');
  if (raw.after !== null && !validAfter(raw.after)) bad('after');
  if (typeof raw.done !== 'boolean') bad('done');
  return {
    v: 1,
    day: raw.day as string,
    writesToday: raw.writesToday as number,
    after: raw.after as string | null,
    done: raw.done as boolean,
  };
}

/** One CVE entry of an NVD feed is a few KB; anything this large is not a CVE entry. */
export const MAX_FEED_ITEM_CHARS = 8 * 1024 * 1024;

/**
 * The elements of the top-level `vulnerabilities` array of an NVD feed, as JSON text, one at a time, without
 * holding the document. String-aware (braces inside strings and escaped quotes are not structure).
 */
export async function* feedItems(chunks: AsyncIterable<Buffer | string>): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  let depth = 0;
  let inString = false;
  let escaped = false;
  let lastKey = '';
  let keyBuf: string | null = null;
  let inArray = false;
  let item: string[] | null = null;
  let itemChars = 0;
  let start = 0;
  for await (const chunk of chunks) {
    const text = typeof chunk === 'string' ? chunk : decoder.decode(chunk, { stream: true });
    start = 0;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i] as string;
      if (inString) {
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '"') {
          inString = false;
          if (keyBuf !== null) {
            lastKey = keyBuf;
            keyBuf = null;
          }
        } else if (keyBuf !== null) keyBuf += ch;
        continue;
      }
      if (ch === '"') {
        inString = true;
        // Only keys of the top object are tracked (to find `vulnerabilities`).
        if (depth === 1 && !inArray) keyBuf = '';
      } else if (ch === '{' || ch === '[') {
        depth++;
        if (depth === 2 && ch === '[' && lastKey === 'vulnerabilities') inArray = true;
        else if (inArray && depth === 3 && ch === '{') {
          item = [];
          itemChars = 0;
          start = i;
        }
      } else if (ch === '}' || ch === ']') {
        if (inArray && depth === 3 && ch === '}' && item) {
          item.push(text.slice(start, i + 1));
          if (itemChars + i + 1 - start > MAX_FEED_ITEM_CHARS)
            throw new Error(`${JOB}: NVD feed item over the size limit`);
          yield item.join('');
          item = null;
        } else if (inArray && depth === 2 && ch === ']') inArray = false;
        depth--;
      }
    }
    if (item) {
      item.push(text.slice(start));
      itemChars += text.length - start;
      if (itemChars > MAX_FEED_ITEM_CHARS) throw new Error(`${JOB}: NVD feed item over the size limit`);
      start = 0;
    }
  }
  if (depth !== 0 || inString) throw new Error(`${JOB}: truncated NVD feed`);
}

/** The parser of each CVE fix source whose licence allows ingesting. A source missing here is skipped. */
export async function cveParsers(
  registry: ReadonlyMap<string, SourceConfig> = SOURCE_BY_ID,
): Promise<Map<CveFixSource, ParserModule>> {
  const out = new Map<CveFixSource, ParserModule>();
  for (const id of SOURCES) {
    const source = registry.get(id);
    if (!source?.parser || !canIngest(source.licence)) continue;
    out.set(id, await loadParser(source.parser));
  }
  return out;
}

const freshSource = (): SourceCounts => ({
  records: 0,
  recordsWithFixes: 0,
  refsByKind: Object.fromEntries(FIX_KINDS.map((k) => [k, 0])) as Record<FixKind, number>,
  skipped: emptySkips(),
  parseFailures: 0,
  dropped: 0,
});

interface Item {
  key: string;
  rows: FixRefRow[];
}

export async function backfillCve(
  job: Job,
  ctx: JobContext,
  jobDeps: JobDeps = {},
  limits: CveBackfillLimits = DEFAULT_LIMITS,
  opts: CveBackfillOptions = {},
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
  const lastYear = limits.lastYear ?? now().getUTCFullYear();
  const stored = await ctx.api.getObject(STATE_KEY);
  const state: CveBackfillState = stored
    ? parseState(stored)
    : { v: 1, day: today, writesToday: 0, after: null, done: false };
  if (state.day !== today) {
    state.day = today;
    state.writesToday = 0;
  }
  const parsers = await cveParsers(registry);
  const dl = {
    ...(jobDeps.fetch ? { fetch: jobDeps.fetch } : {}),
    ...(jobDeps.sleep ? { sleep: jobDeps.sleep } : {}),
  };

  const counts: CveBackfillCounts = {
    jobId: job.id,
    createdAt: now().toISOString(),
    dryRun: dry,
    dailyWriteCap: limits.dailyWriteCap,
    bySource: { 'cve-list': freshSource(), nvd: freshSource() },
    noDate: 0,
    missingYears: [],
    records: 0,
    recordsWithFixes: 0,
    writes: 0,
    derivedUnits: 0,
    writesToday: state.writesToday,
    done: state.done,
    remainingEstimate: { units: state.done ? 0 : null, days: state.done ? 0 : null },
    complete: true,
  };

  const uploaded: InboxChunkRef[] = [];
  if (!state.done || dry) {
    // 3. Stored fix_refs rows. Rows of the CVE sources are compared with; a dry run also derives with the rest.
    const view = new Map<string, FixRefRow[]>();
    const others = new Map<string, FixRefRow[]>();
    let storedRows = 0;
    for await (const row of ctx.api.allRows('fix_refs')) {
      if (typeof row.source !== 'string' || typeof row.source_id !== 'string') continue;
      storedRows++;
      if ((SOURCES as readonly string[]).includes(row.source)) {
        const k = recordKey(row.source, row.source_id);
        view.set(k, [...(view.get(k) ?? []), row as unknown as FixRefRow]);
      } else if (dry && typeof row.vuln_key === 'string') {
        others.set(row.vuln_key, [...(others.get(row.vuln_key) ?? []), row as unknown as FixRefRow]);
      }
    }
    ctx.log('read', { storedRefs: storedRows, dryRun: dry, after: state.after });

    const items: Item[] = [];
    const keep = (source: CveFixSource, advisory: AdvisoryRecord) => {
      const c = counts.bySource[source];
      const rows = fixRefRows(advisory);
      if (rows.length === 0) return;
      c.recordsWithFixes++;
      for (const r of rows) c.refsByKind[r.kind]++;
      items.push({ key: recordKey(source, advisory.sourceId), rows });
    };
    const advisoryOf = (records: ParsedRecord[], source: CveFixSource) =>
      records.find((r): r is AdvisoryRecord => isAdvisoryRecord(r) && r.source === source);

    await withScratch(job.id, async (dir) => {
      // 4. NVD feeds: dates of every CVE (for the kernel records), and the patch-link records.
      const dates = new Map<string, { published?: string; modified: string }>();
      const nvd = parsers.get('nvd');
      for (let year = FIRST_NVD_YEAR; year <= lastYear; year++) {
        if (overBudget()) {
          counts.complete = false;
          return;
        }
        const path = join(dir, `nvd-${year}.json.gz`);
        try {
          await download(nvdFeedUrl(year), path, { ...dl, gunzip: false });
        } catch (err) {
          if (err instanceof Error && err.message === 'download refused: status 404') {
            counts.missingYears.push(year);
            continue;
          }
          throw err;
        }
        const c = counts.bySource.nvd;
        try {
          for await (const text of feedItems(createReadStream(path).pipe(createGunzip()))) {
            let entry: unknown;
            try {
              entry = JSON.parse(text);
            } catch {
              c.parseFailures++;
              continue;
            }
            const cve = isObj(entry) && isObj(entry.cve) ? entry.cve : null;
            if (!cve || typeof cve.id !== 'string') {
              c.parseFailures++;
              continue;
            }
            c.records++;
            if (typeof cve.lastModified === 'string')
              dates.set(normaliseId(cve.id), {
                ...(typeof cve.published === 'string' ? { published: cve.published } : {}),
                modified: cve.lastModified,
              });
            if (!nvd) continue;
            // Only records with a patch link are parsed in full.
            if (cve.vulnStatus === 'Rejected' || patchFixesOf(cve.references).length === 0) continue;
            let records: ParsedRecord[];
            try {
              const parsed = nvd.parse({ cve });
              records = Array.isArray(parsed) ? parsed : parsed.records;
            } catch {
              c.parseFailures++;
              continue;
            }
            const advisory = advisoryOf(records, 'nvd');
            if (!advisory) {
              c.dropped++;
              continue;
            }
            patchFixesOf(cve.references, c.skipped);
            keep('nvd', advisory);
          }
        } finally {
          await rm(path, { force: true });
        }
        ctx.log('nvd feed', { year, records: c.records, withFixes: c.recordsWithFixes });
      }

      // 5. The kernel CNA's records, with NVD's dates.
      const kernel = parsers.get('cve-list');
      if (kernel && !overBudget()) {
        const c = counts.bySource['cve-list'];
        const path = join(dir, 'kernel-vulns.tar.gz');
        await download(KERNEL_SNAPSHOT, path, { ...dl, gunzip: false });
        try {
          await readTarGz(createReadStream(path), async (e) => {
            if (!KERNEL_PATH.test(e.path)) return;
            c.records++;
            let rec: unknown;
            try {
              rec = JSON.parse(await e.text());
            } catch {
              c.parseFailures++;
              return;
            }
            const meta = isObj(rec) && isObj(rec.cveMetadata) ? rec.cveMetadata : null;
            if (!meta || typeof meta.cveId !== 'string') {
              c.parseFailures++;
              return;
            }
            if (meta.state !== 'PUBLISHED') {
              c.dropped++;
              return;
            }
            const d = dates.get(normaliseId(meta.cveId));
            if (!d) {
              counts.noDate++;
              return;
            }
            meta.datePublished ??= d.published;
            meta.dateUpdated ??= d.modified;
            let records: ParsedRecord[];
            try {
              const parsed = kernel.parse(rec);
              records = Array.isArray(parsed) ? parsed : parsed.records;
            } catch {
              c.parseFailures++;
              return;
            }
            const advisory = advisoryOf(records, 'cve-list');
            if (!advisory) return;
            const containers = (rec as { containers?: { cna?: unknown } }).containers;
            if (isObj(containers?.cna)) cveFixesOf(containers.cna, c.skipped);
            keep('cve-list', advisory);
          });
        } finally {
          await rm(path, { force: true });
        }
        ctx.log('kernel', { records: c.records, withFixes: c.recordsWithFixes, noDate: counts.noDate });
      } else if (kernel) counts.complete = false;
    });

    for (const s of SOURCES) {
      counts.records += counts.bySource[s].records;
      counts.recordsWithFixes += counts.bySource[s].recordsWithFixes;
    }
    items.sort((a, b) => cmp(a.key, b.key));

    if (dry) {
      // 6. Dry run: what every record would send, and the rows the loader would derive.
      for (const it of items) {
        const writes = fixRefWrites(it.rows, view.get(it.key) ?? []);
        counts.writes += writeUnits(writes);
        counts.derivedUnits += DERIVED_UNITS_PER_ROW * writes.length;
      }
      counts.remainingEstimate = {
        units: counts.writes,
        days: Math.ceil(counts.writes / limits.dailyWriteCap),
      };
      counts.derivedSince2024 = derivedSplit(items, others, now().toISOString());
      counts.gradesSince2024 = gradeSplit(items, others, now().toISOString());
    } else if (counts.complete) {
      // 7. Write run: the records after `after`, until the cap or the time budget stops it.
      let remaining = Math.max(0, limits.dailyWriteCap - state.writesToday);
      let current: InboxRow[] = [];
      const upload = async () => {
        if (current.length === 0) return;
        const rows = current;
        current = [];
        const key = inboxChunkKey(job.id, uploaded.length);
        await ctx.api.putObject(
          key,
          gzipSync(`${rows.map((r) => JSON.stringify(r)).join('\n')}\n`),
          'application/gzip',
        );
        uploaded.push({ key, rows: rows.length });
      };
      let finished = true;
      const from = state.after;
      for (const it of items) {
        if (state.after !== null && cmp(it.key, state.after) <= 0) continue;
        if (overBudget()) {
          finished = false;
          counts.complete = false;
          break;
        }
        const writes = fixRefWrites(it.rows, view.get(it.key) ?? []);
        const cost = writeUnits(writes);
        if (cost > remaining) {
          finished = false;
          break;
        }
        for (const w of writes) {
          current.push(w);
          if (current.length >= MAX_ROWS_PER_CHUNK) await upload();
        }
        remaining -= cost;
        counts.writes += cost;
        counts.derivedUnits += DERIVED_UNITS_PER_ROW * writes.length;
        state.after = it.key;
      }
      await upload();
      if (finished) state.done = true;
      ctx.log('walked', { from, to: state.after, units: counts.writes, done: state.done });
    }
  }

  // 8. The manifest (every chunk is up), then counts, then the state.
  if (!dry) {
    state.writesToday += counts.writes;
    counts.writesToday = state.writesToday;
    counts.done = state.done;
    if (state.done) counts.remainingEstimate = { units: 0, days: 0 };
  }
  const manifest: InboxManifest = { jobId: job.id, createdAt: now().toISOString(), chunks: uploaded };
  await ctx.api.putObject(inboxManifestKey(job.id), JSON.stringify(manifest), 'application/json');
  await ctx.api.putObject(`jobs/${job.id}/counts.json`, JSON.stringify(counts), 'application/json');
  if (dry) {
    ctx.log('counted', { records: counts.records, units: counts.writes, complete: counts.complete });
    return;
  }
  await ctx.api.putObject(STATE_KEY, JSON.stringify(state), 'application/json');
  ctx.log('state written', { chunks: uploaded.length, units: counts.writes, done: state.done });
}

/** `fix_commits` rows of CVEs whose earliest record is from HOT_SINCE on, as the loader would derive them. */
function* derivedSince(
  items: readonly Item[],
  others: ReadonlyMap<string, FixRefRow[]>,
  now: string,
): Generator<FixCommitRow> {
  const byVuln = new Map<string, FixRefRow[]>();
  for (const it of items)
    for (const r of it.rows) byVuln.set(r.vuln_key, [...(byVuln.get(r.vuln_key) ?? []), r]);
  for (const [vulnKey, mine] of byVuln) {
    if (!isCve(vulnKey)) continue;
    const refs = [...mine, ...(others.get(vulnKey) ?? [])];
    const dates = refs.flatMap((r) => (typeof r.published === 'string' ? [r.published] : [])).sort(cmp);
    if (!dates[0] || dates[0] < HOT_SINCE) continue;
    yield* deriveFixCommits(vulnKey, refs, [], now).upserts;
  }
}

/** `fix_commits` rows of CVEs whose earliest record is from HOT_SINCE on, by origin and confidence. */
export function derivedSplit(
  items: readonly Item[],
  others: ReadonlyMap<string, FixRefRow[]>,
  now: string,
): OriginSplit {
  const out: OriginSplit = {
    advisory: { high: 0, medium: 0, low: 0 },
    cna_git: { high: 0, medium: 0, low: 0 },
    patch_ref: { high: 0, medium: 0, low: 0 },
  };
  for (const u of derivedSince(items, others, now)) out[u.origin][u.confidence]++;
  return out;
}

/** The same rows by grade. */
export function gradeSplit(
  items: readonly Item[],
  others: ReadonlyMap<string, FixRefRow[]>,
  now: string,
): GradeSplit {
  const out: GradeSplit = { gold: 0, silver: 0, ungraded: 0, bisected: 0 };
  for (const u of derivedSince(items, others, now)) {
    out[u.grade ?? 'ungraded']++;
    if (u.bisected === 1) out.bisected++;
  }
  return out;
}

export const run = async (job: Job, ctx: JobContext, jobDeps: JobDeps = {}): Promise<void> =>
  backfillCve(job, ctx, jobDeps, DEFAULT_LIMITS, await readOptions(job, ctx));
