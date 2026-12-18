import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { normaliseId } from '@ti/core/ids';
import type { InboxRow } from '@ti/core/inbox';
import { jobPrefix, lookupVulnKey } from '@ti/core/r2-keys';
import type { AdvisoryRecord, ParsedRecord } from '@ti/core/types';
import { affectedRows, packageCost, packageWrites, ROW_COST } from '@ti/linker/affected';
import { countQuiet, firstLoadQuiet, holdOver } from '@ti/linker/age';
import { fixRefRows } from '@ti/linker/fixes';
import { candidateIds, type HubRecord } from '@ti/linker/hubs';
import { isAdvisoryRecord, isSignalRecord, isVulnRecord } from '@ti/linker/kinds';
import { type LinkDeps, link } from '@ti/linker/link';
import { type LinkTable, pkOf } from '@ti/linker/tables';
import { loadParser, type ParserModule } from '@ti/parsers/load';
import type { ChangeItem } from '@ti/patterns/changelist';
import { globToRegExp } from '@ti/patterns/util';
import { SOURCE_BY_ID, type SourceConfig } from '@ti/sources/registry';
import type { RowTable } from '../client.ts';
import {
  applyCap,
  fetchItem,
  fetchItems,
  type ListLine,
  MAX_LIST_DOCS,
  type Pair,
  readChangeList,
  readPair,
} from '../lib/changelist.ts';
import { download } from '../lib/download.ts';
import { fetchDocument, MAX_DOC_BYTES, readTextLimited } from '../lib/http.ts';
import { writeInbox } from '../lib/inbox.ts';
import { lakeObjectKey, writeLakePart } from '../lib/lake.ts';
import { mapLimited } from '../lib/pool.ts';
import { MAX_TOTAL_BYTES, readTarGz } from '../lib/tar.ts';
import { newUlid } from '../lib/ulid.ts';
import { lakeDeps, withScratch } from '../lib/work.ts';
import { readSingleFile } from '../lib/zip.ts';
import type { Job, JobContext, JobDeps } from '../types.ts';

const BATCH = 5000;
const ROW_TABLES: readonly string[] = ['vulns', 'advisories', 'signals'];
const PACKAGE_TABLES: ReadonlySet<string> = new Set(['affected', 'package_advisories', 'fix_refs']);
const isPackageRow = (r: InboxRow): boolean => PACKAGE_TABLES.has(r.table);
/** A first-load never announces: its `new_advisory` change is dropped in every mode, kept package rows or not. */
const isNewAdvisory = (r: InboxRow): boolean => r.table === 'changes' && r.row.kind === 'new_advisory';
/**
 * Package meter units one update (`big-file`) may send. A change-list update stops short of the line that would pass
 * it, and the cursor stays on the last line it took, so the next run carries on (`packageUnitsOf`). Until 18 Dec 2026
 * every update dropped all its package rows past this cap instead: 7 of Ubuntu's 8 update jobs did, leaving 53,829
 * records with stale or missing package rows. An archive update still leaves its package rows to the backfill, since
 * an archive has no line to stop at.
 */
export const UPDATE_PACKAGE_WRITE_CAP = 200_000;
/** Change-list lines fetched at a time by an update that counts package units, so it stops fetching at the cap. */
export const STOP_SHORT_SLICE = 200;

/**
 * The package meter units a document's records send from a sandbox (which reads no stored package rows): every
 * range, the `package_advisories` row and the `fix_refs` rows, as `link` builds them.
 */
export function packageUnitsOf(records: readonly ParsedRecord[]): number {
  let units = 0;
  for (const r of records) {
    if (!isAdvisoryRecord(r)) continue;
    const a = r as AdvisoryRecord;
    units += packageCost(packageWrites(a, affectedRows(a), { ranges: [] }));
    units += fixRefRows(a).length * ROW_COST.fix_refs;
  }
  return units;
}

const lineKey = (time: string, ref: string) => `${time}\u0000${ref}`;

/**
 * Fetches `lines` in list order, `STOP_SHORT_SLICE` at a time, and feeds each document until the next one would take
 * the package units past `cap`. Always takes the first document, so a run moves on even when one record is over the
 * cap. Returns the last line taken when it stopped short (the cursor for the next run), else `undefined`.
 */
export async function fetchUntilPackageCap(
  lines: readonly ListLine[],
  fetchSlice: (
    slice: readonly ListLine[],
    onItem: (item: ChangeItem) => void,
  ) => Promise<{ oversize: number; oversizeRefs: string[] }>,
  parse: (item: ChangeItem) => ParsedRecord[],
  feed: (item: ChangeItem) => void,
  cap: number,
): Promise<{ reached?: Pair; units: number; taken: number; oversize: number; oversizeRefs: string[] }> {
  let units = 0;
  let taken = 0;
  let oversize = 0;
  const oversizeRefs: string[] = [];
  let last: ListLine | undefined;
  for (let i = 0; i < lines.length; i += STOP_SHORT_SLICE) {
    const slice = lines.slice(i, i + STOP_SHORT_SLICE);
    const got = new Map<string, ChangeItem>();
    const out = await fetchSlice(slice, (item) => got.set(lineKey(item.time, item.ref), item));
    for (const line of slice) {
      const item = got.get(lineKey(line.time, line.ref));
      if (!item) {
        // Over the size limit: skipped and on record (`skipped.json`), like any update.
        last = line;
        continue;
      }
      const u = packageUnitsOf(parse(item));
      if (taken > 0 && units + u > cap) {
        oversize += out.oversize;
        for (const r of out.oversizeRefs) if (oversizeRefs.length < 200) oversizeRefs.push(r);
        return { reached: last ? [last.time, last.ref] : undefined, units, taken, oversize, oversizeRefs };
      }
      units += u;
      taken++;
      last = line;
      feed(item);
    }
    oversize += out.oversize;
    for (const r of out.oversizeRefs) if (oversizeRefs.length < 200) oversizeRefs.push(r);
  }
  return { units, taken, oversize, oversizeRefs };
}

const isJsonPath = (url: string) => /\.json(\.gz)?$/.test(new URL(url).pathname);

/**
 * A `file` input served as a zip (CWE's `cwec_latest.xml.zip`) is unpacked before parsing: its single document,
 * with the extension before `.zip` when there is one. Until 18 Dec 2026 the zip bytes went to the parser as text
 * ("cwe: unexpected root element <M>"). The parser takes the whole document, so it is read whole; the cap bounds it.
 * 128 MiB keeps the inflated buffer plus its string (UTF-16, up to twice the bytes) well under the sandbox's memory;
 * CWE is 19 MB today.
 */
export const ZIPPED_FILE_MAX_BYTES = 128 * 1024 * 1024;
/** `xml` for `….xml.zip`, `''` for a bare `….zip`, null when the URL is not a zip. */
export function zippedFileExt(url: string): string | null {
  const m = /(?:\.([A-Za-z0-9]+))?\.zip$/i.exec(new URL(url).pathname);
  return m ? (m[1] ?? '') : null;
}

const SHARDS_AT_ONCE = 8;
const LIST_PAGE_OBJECTS = 1000;
const LIST_MAX_PAGES = 5;
const SHARD_PREFIX = 'lookup/vuln/';

/**
 * The linker's read access in a sandbox: D1 rows through the API (cached; the three tables are paged together
 * on first use) and cold shards (listed once, then fetched in bulk by `prime`).
 */
export function sandboxLinkDeps(ctx: JobContext, now: () => Date) {
  const tables = new Map<string, Map<string, Record<string, unknown>>>();
  for (const t of ROW_TABLES) tables.set(t, new Map());
  let loading: Promise<void> | null = null;
  const loadAll = (): Promise<void> => {
    loading ??= Promise.all(
      ROW_TABLES.map(async (table) => {
        const rows = tables.get(table) as Map<string, Record<string, unknown>>;
        for await (const row of ctx.api.allRows(table as RowTable)) {
          const pk = pkOf(table as LinkTable, row);
          // A row a finished batch already merged wins over the one the API holds.
          if (!rows.has(pk)) rows.set(pk, row);
        }
      }),
    ).then(() => undefined);
    return loading;
  };

  const shards = new Map<string, Record<string, unknown> | null>();
  let listed: Set<string> | null = null;
  const listShards = async (): Promise<Set<string>> => {
    if (listed) return listed;
    const seen = new Set<string>();
    let n = 0;
    for await (const o of ctx.api.list(SHARD_PREFIX)) {
      if (++n > LIST_PAGE_OBJECTS * LIST_MAX_PAGES) break;
      seen.add(o.key);
    }
    listed = seen;
    ctx.log('shards listed', { shards: seen.size });
    return seen;
  };
  const loadShard = async (shardKey: string): Promise<void> => {
    if (shards.has(shardKey)) return;
    const bytes = await ctx.api.getObject(shardKey);
    let shard: Record<string, unknown> | null = null;
    if (bytes) {
      const parsed = JSON.parse(new TextDecoder().decode(bytes)) as unknown;
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed))
        shard = parsed as Record<string, unknown>;
    }
    shards.set(shardKey, shard);
  };

  const deps: LinkDeps = {
    async read(table, keys) {
      if (!ROW_TABLES.includes(table)) return [];
      await loadAll();
      const rows = tables.get(table) as Map<string, Record<string, unknown>>;
      const out: Record<string, unknown>[] = [];
      for (const k of keys) {
        const hit = rows.get(pkOf(table as LinkTable, k));
        if (hit) out.push(hit);
      }
      return out;
    },
    async lookupCold(vulnKey) {
      const shardKey = lookupVulnKey(vulnKey);
      // A shard the listing did not show does not exist: no request.
      if (!shards.has(shardKey) && (await listShards()).has(shardKey)) await loadShard(shardKey);
      const shard = shards.get(shardKey);
      const key = normaliseId(vulnKey);
      const row = shard && Object.hasOwn(shard, key) ? shard[key] : null;
      return typeof row === 'object' && row !== null && !Array.isArray(row)
        ? (row as Record<string, unknown>)
        : null;
    },
    now,
    newId: () => newUlid(now().getTime()),
  };
  /** Before a batch: fetches, up to 8 at a time, the listed shards the batch's IDs fall in. */
  const prime = async (records: ParsedRecord[]): Promise<void> => {
    const exists = await listShards();
    const wanted = new Set<string>();
    for (const r of records) {
      if (!(isVulnRecord(r) || isAdvisoryRecord(r) || isSignalRecord(r))) continue;
      for (const id of candidateIds(r as HubRecord) ?? []) {
        const shardKey = lookupVulnKey(id);
        if (exists.has(shardKey) && !shards.has(shardKey)) wanted.add(shardKey);
      }
    }
    await mapLimited([...wanted], SHARDS_AT_ONCE, loadShard);
  };
  /** After a batch: its upserts and deletes become visible to the next batch. */
  const merge = (rows: InboxRow[]) => {
    for (const r of rows) {
      const t = tables.get(r.table);
      if (!t) continue;
      const pk = pkOf(r.table as LinkTable, r.row);
      if (r.op === 'delete') t.delete(pk);
      else t.set(pk, r.row);
    }
  };
  return { deps, merge, prime };
}

export type InputShape = 'file' | 'changelist' | 'change-item' | 'archive' | 'git-file' | 'tar-json';
export type LoadMode = 'first-load' | 'update';

/** Data files only, as in the git pattern (`packages/patterns/src/git.ts`). */
const DATA_EXTENSIONS = new Set(['json', 'csv', 'md', 'xml', 'yaml', 'yml', 'txt']);
export const DEFAULT_MAX_FILES = 400_000;
export const HARD_MAX_FILES = 1_000_000;
export const DEFAULT_MAX_BYTES = MAX_TOTAL_BYTES;
export const HARD_MAX_BYTES = 20 * 1024 ** 3;
const PROGRESS_EVERY = 10_000;

/** The most a git archive may take on disk. */
const ARCHIVE_DOWNLOAD_BYTES = 4 * 1024 ** 3;
/**
 * `tar-json` limits. The CPE feed (18 Dec 2026) is 86 MB gzip, 925 MB unpacked, 14 JSON chunks of about 52 MB; the
 * caps leave room to grow and stop a runaway file. Each chunk is parsed whole, so one chunk must fit in the heap.
 */
export const TAR_JSON_DOWNLOAD_BYTES = 512 * 1024 ** 2;
export const TAR_JSON_MAX_ENTRY_BYTES = 128 * 1024 ** 2;
export const TAR_JSON_MAX_TOTAL_BYTES = 4 * 1024 ** 3;
export const TAR_JSON_MAX_ENTRIES = 200;

const AS_OF_BYTES = 4096;
const ZONED_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?([zZ]|[+-]\d{2}:?\d{2})$/;

/**
 * When a `firstLoad` feed was built (`firstLoad.asOf`): an ISO timestamp with a zone, as UTC. Read before the download,
 * so a feed rebuilt meanwhile makes the next update re-read a little, never skip. Throws when it cannot be read.
 */
export async function feedAsOf(
  asOf: { url: string; pattern: string },
  net: { fetch?: typeof fetch; sleep?: (ms: number) => Promise<void> },
): Promise<string> {
  const res = await fetchDocument(asOf.url, net);
  const text = res ? await readTextLimited(res, 1024 * 1024) : null;
  const m = text === null ? null : new RegExp(asOf.pattern).exec(text.slice(0, AS_OF_BYTES));
  const raw = m?.[1]?.trim() ?? '';
  const t = ZONED_ISO.test(raw) ? Date.parse(raw) : Number.NaN;
  if (Number.isNaN(t)) throw new Error('feed: build time not found (firstLoad.asOf)');
  return new Date(t).toISOString();
}

/** The archive caps for a source: its own values, kept within the hard ceilings. */
export function archiveLimits(git: { maxFiles?: number; maxBytes?: number }) {
  const pick = (v: number | undefined, dflt: number, hard: number) =>
    v !== undefined && Number.isFinite(v) && v > 0 ? Math.min(Math.floor(v), hard) : dflt;
  return {
    maxFiles: pick(git.maxFiles, DEFAULT_MAX_FILES, HARD_MAX_FILES),
    maxBytes: pick(git.maxBytes, DEFAULT_MAX_BYTES, HARD_MAX_BYTES),
  };
}
const GIT_FILE_HOST = 'https://raw.githubusercontent.com';
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Which kind of input `url` is for this source. */
export function inputShape(source: SourceConfig, url: string): InputShape {
  if (source.pattern === 'changelist') {
    return url === source.pull?.changelist?.listUrl ? 'changelist' : 'change-item';
  }
  if (source.pattern === 'git') {
    const repo = source.pull?.git?.repo;
    if (
      repo &&
      new RegExp(`^https://github\\.com/${escapeRe(repo)}/archive/[0-9a-fA-F]{40}\\.tar\\.gz$`).test(url)
    )
      return 'archive';
    return 'git-file';
  }
  // A bulk feed of JSON documents (the `since` pattern's `firstLoad.url`): each `.json` entry is one document.
  if (
    source.pattern === 'since' &&
    url === source.pull?.since?.firstLoad?.url &&
    /\.tar\.gz$/.test(new URL(url).pathname)
  )
    return 'tar-json';
  return 'file';
}

/** Parses documents one at a time. A throwing document is counted and skipped. */
function documentParser(parser: ParserModule) {
  let records: ParsedRecord[] = [];
  let docs = 0;
  let failed = 0;
  let skipped = 0;
  let firstError: unknown;
  return {
    /** Takes the records parsed so far and starts an empty buffer. */
    drain(): ParsedRecord[] {
      const out = records;
      records = [];
      return out;
    },
    pending: () => records.length,
    feed(input: unknown): void {
      docs++;
      try {
        const parsed = parser.parse(input);
        for (const r of (Array.isArray(parsed) ? parsed : parsed.records) as ParsedRecord[]) records.push(r);
        if (!Array.isArray(parsed)) skipped += parsed.skipped ?? 0;
      } catch (err) {
        failed++;
        firstError ??= err;
      }
    },
    /** `skipped`: rows the parser dropped on purpose (ParseResult.skipped), summed over documents. */
    stats: () => ({ docs, failed, skipped }),
    /** Fails with the first error when every document threw. */
    finish(): void {
      if (docs > 0 && failed === docs)
        throw firstError instanceof Error ? firstError : new Error(String(firstError));
    },
  };
}

interface Request {
  cursor?: { kind?: string; value?: string };
  from?: { kind?: string; value?: string };
}

async function readRequest(ctx: JobContext, jobId: string): Promise<Request> {
  const bytes = await ctx.api.getObject(`${jobPrefix(jobId)}request.json`);
  if (!bytes) return {};
  try {
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as unknown;
    return typeof parsed === 'object' && parsed !== null ? (parsed as Request) : {};
  } catch {
    return {};
  }
}

/** Downloads a source's input (a file, a change list or an archive), parses it, links it and writes the load. */
export async function runLoad(
  job: Job,
  ctx: JobContext,
  jobDeps: JobDeps = {},
  mode: LoadMode = 'first-load',
): Promise<void> {
  if (!job.sourceId) throw new Error(`${job.kind} needs a sourceId`);
  const source = SOURCE_BY_ID.get(job.sourceId);
  if (!source) throw new Error(`unknown source ${job.sourceId}`);
  if (!source.parser) throw new Error(`source ${source.id} has no parser`);
  const url =
    job.url ??
    source.pull?.heavy?.url ??
    source.pull?.fingerprint?.url ??
    source.pull?.changelist?.listUrl ??
    source.urls?.[0];
  if (!url) throw new Error(`source ${source.id} has no URL`);
  // A `{version}` URL is filled in by the heavy pattern; a job started without that URL cannot guess it.
  if (url.includes('{version}'))
    throw new Error(`source ${source.id} needs the job URL (its URL has {version})`);
  const now = jobDeps.now ?? (() => new Date());
  const net = {
    ...(jobDeps.fetch ? { fetch: jobDeps.fetch } : {}),
    ...(jobDeps.sleep ? { sleep: jobDeps.sleep } : {}),
  };

  const shape = inputShape(source, url);
  const parser = await loadParser(source.parser);
  ctx.log('input', { shape, mode });
  const { deps, merge, prime } = sandboxLinkDeps(ctx, now);
  const rows: InboxRow[] = [];
  let docsLinked = 0;
  let skipped = 0;
  let total = 0;
  let parts = 0;
  /** Lake keys this attempt has written, removed again if the load fails before the inbox is written. */
  const written: string[] = [];
  const hasRecords = () => total > 0;
  /** Set when an update stopped short of the end of its window: the last change-list line it took. */
  let reached: Pair | undefined;
  /** A `tar-json` feed's build time (`firstLoad.asOf`): the source's cursor once the load completes. */
  let builtAt: string | undefined;
  // Package rows: first-load mode never writes them (they would load at first-load priority, days late, outside
  // the backfill's cap), nor does an update from a whole archive or one over the cap.
  const keepPackages = mode === 'update' && shape !== 'archive';
  let packageCost = 0;
  let packageDropped = 0;
  let announceDropped = 0;
  let packageOver = false;
  /** A change-list update that stopped at the package cap (its cursor is the last line it took). */
  let stoppedShort = false;
  /** Alertable change rows kept so far (an update holds the rest past MAX_ALERTS_PER_RUN), and the quiet counts. */
  let alertable = 0;
  const quietTotals = { old: 0, firstLoad: 0, held: 0 };
  const reason = mode === 'first-load' ? 'first-load' : shape === 'archive' ? 'archive' : 'over cap';

  /** Links one batch, keeps its hot rows and writes its records as one lake part, so none are held after. */
  const processBatch = async (batch: ParsedRecord[]): Promise<void> => {
    if (batch.length === 0) return;
    await prime(batch);
    const result = await link(batch, deps);
    merge(result.rows);
    const batchChanges: Record<string, unknown>[] = [];
    for (const r of result.rows) {
      if (isNewAdvisory(r)) {
        announceDropped++;
        continue;
      }
      if (isPackageRow(r)) {
        if (!keepPackages || packageOver) {
          packageDropped++;
          continue;
        }
        packageCost += ROW_COST[r.table as keyof typeof ROW_COST] ?? 0;
        // A change-list update already took only the lines under the cap; never drop its package rows.
        if (packageCost > UPDATE_PACKAGE_WRITE_CAP && shape !== 'changelist') {
          packageOver = true;
          let at = 0;
          for (const kept of rows) {
            if (isPackageRow(kept)) packageDropped++;
            else rows[at++] = kept;
          }
          rows.length = at;
          packageDropped++;
          continue;
        }
      }
      rows.push(r);
      if (r.table === 'changes') batchChanges.push(r.row);
    }
    // Quiet rows are stored like any other. The linker set `old`; a first load makes the rest `first_load`,
    // and an update holds what passes the per-job limit.
    if (mode === 'first-load') firstLoadQuiet(batchChanges);
    else {
      const hold = holdOver(batchChanges, alertable);
      alertable += hold.alerts;
      if (hold.held > 0)
        ctx.log('changes.held', {
          event: 'changes.held',
          jobId: job.id,
          sourceId: source.id,
          held: hold.held,
        });
    }
    const counts = countQuiet(batchChanges);
    quietTotals.old += counts.old;
    quietTotals.firstLoad += counts.firstLoad;
    quietTotals.held += counts.held;
    docsLinked += result.docs.length;
    skipped += result.skipped;
    const lakeRows = batch.map((record, i) => ({
      source: source.id,
      job_id: job.id,
      n: total + i,
      record: JSON.stringify(record),
    }));
    total += batch.length;
    const part = await writeLakePart(
      lakeRows,
      { source: 'VARCHAR', job_id: 'VARCHAR', n: 'BIGINT', record: 'VARCHAR' },
      lakeDeps(job.id, jobDeps, ctx.log),
    );
    const name = parts === 0 ? job.id : `${job.id}-p${parts}`;
    parts++;
    const key = lakeObjectKey('records', source.id, now().getUTCFullYear(), name, part.format);
    written.push(key);
    await ctx.api.putObject(key, part.bytes, 'application/octet-stream');
    ctx.log('lake part written', {
      part: parts,
      records: batch.length,
      format: part.format,
      bytes: part.bytes.byteLength,
    });
  };

  const load = async (): Promise<void> => {
    if (shape === 'file') {
      const records = await withScratch(job.id, async (dir) => {
        const dest = join(dir, 'source');
        const zipExt = zippedFileExt(url);
        const got = await download(url, dest, zipExt === null ? net : { ...net, gunzip: false });
        ctx.log('downloaded', { bytes: got.bytes });
        let text: string;
        let json = isJsonPath(url) || /json/i.test(got.contentType);
        if (zipExt === null) text = await readFile(dest, 'utf8');
        else {
          const doc = readSingleFile(dest, zipExt || null, {
            maxEntries: 1000,
            maxEntryBytes: ZIPPED_FILE_MAX_BYTES,
          });
          ctx.log('unzipped', { entry: doc.name.slice(0, 100), bytes: doc.data.length });
          text = doc.data.toString('utf8');
          json = /\.json$/i.test(doc.name);
        }
        const input = json ? (JSON.parse(text) as unknown) : text;
        const parsed = parser.parse(input);
        return (Array.isArray(parsed) ? parsed : parsed.records) as ParsedRecord[];
      });
      for (let i = 0; i < records.length; i += BATCH) await processBatch(records.slice(i, i + BATCH));
    } else {
      const req = await readRequest(ctx, job.id);
      const target = readPair(req.cursor?.value);
      const docs = documentParser(parser);
      let oversize = 0;
      // Refs of documents over MAX_DOC_BYTES. They are skipped (the cursor moves past them) and written to
      // `jobs/<id>/skipped.json`, so the gap is on record instead of stopping the source for good.
      let oversizeRefs: string[] = [];

      if (shape === 'changelist') {
        const cfg = source.pull?.changelist;
        if (!cfg) throw new Error(`source ${source.id} has no changelist config`);
        const from = mode === 'update' ? readPair(req.from?.value) : null;
        const listed = await withScratch(job.id, async (dir) => {
          const dest = join(dir, 'list');
          const got = await download(url, dest, net);
          ctx.log('downloaded', { bytes: got.bytes });
          return readChangeList(dest, cfg, { from, to: target });
        });
        const capped = applyCap(listed.lines, mode, MAX_LIST_DOCS);
        const { lines, older } = capped;
        reached = capped.reached;
        ctx.log('change list read', {
          lines: lines.length,
          older,
          unreadable: listed.unreadable,
          filtered: listed.filtered,
          partial: reached !== undefined,
          ...(reached ? { reached } : {}),
        });
        if (keepPackages) {
          // Stop short at the package cap, at a whole line, instead of dropping package rows past it.
          const out = await fetchUntilPackageCap(
            lines,
            (slice, onItem) => fetchItems(cfg, slice, { ...net, now }, onItem),
            (item) => {
              // A document that does not parse sends nothing; `docs.feed` counts the failure.
              try {
                const parsed = parser.parse(item);
                return (Array.isArray(parsed) ? parsed : parsed.records) as ParsedRecord[];
              } catch {
                return [];
              }
            },
            (item) => docs.feed(item),
            UPDATE_PACKAGE_WRITE_CAP,
          );
          oversize = out.oversize;
          oversizeRefs = out.oversizeRefs;
          stoppedShort = out.reached !== undefined;
          if (out.reached) reached = out.reached;
          ctx.log('package units', {
            units: out.units,
            lines: out.taken,
            cap: UPDATE_PACKAGE_WRITE_CAP,
            stoppedShort,
            ...(out.reached ? { reached: out.reached } : {}),
          });
        } else {
          const out = await fetchItems(cfg, lines, { ...net, now }, (item) => docs.feed(item));
          oversize = out.oversize;
          oversizeRefs = out.oversizeRefs;
        }
      } else if (shape === 'change-item') {
        const cfg = source.pull?.changelist;
        if (!cfg) throw new Error(`source ${source.id} has no changelist config`);
        if (!target) throw new Error('change-item needs a [time, ref] cursor in the request');
        const item = await fetchItem({ itemUrl: url }, { time: target[0], ref: target[1] }, net);
        if (item) docs.feed(item);
        else {
          oversize = 1;
          oversizeRefs = [target[1]];
        }
      } else if (shape === 'tar-json') {
        const asOf = source.pull?.since?.firstLoad?.asOf;
        if (asOf) {
          builtAt = await feedAsOf(asOf, net);
          ctx.log('feed built', { at: builtAt });
        }
        let kept = 0;
        let filtered = 0;
        const tar = await withScratch(job.id, async (dir) => {
          const file = join(dir, 'feed.tar.gz');
          const t0 = Date.now();
          const got = await download(url, file, { ...net, gunzip: false, maxBytes: TAR_JSON_DOWNLOAD_BYTES });
          ctx.log('feed downloaded', { bytes: got.bytes, durationMs: Date.now() - t0 });
          return readTarGz(
            createReadStream(file),
            async (entry) => {
              if (!/\.json$/i.test(entry.path)) {
                filtered++;
                return;
              }
              if (++kept > TAR_JSON_MAX_ENTRIES) throw new Error('feed has too many JSON files');
              docs.feed(JSON.parse(await entry.text()) as unknown);
              while (docs.pending() >= BATCH) await processBatch(docs.drain());
              ctx.log('feed document parsed', { document: kept, bytes: entry.size });
            },
            { maxEntryBytes: TAR_JSON_MAX_ENTRY_BYTES, maxTotalBytes: TAR_JSON_MAX_TOTAL_BYTES },
          );
        });
        // An entry over the size cap is skipped by the reader; a feed missing part of its data must not load.
        if (tar.skipped > 0)
          throw new Error(`feed: ${tar.skipped} entries skipped (over the size limit or not files)`);
        if (kept === 0) throw new Error('feed: no JSON documents');
        if (docs.stats().failed > 0)
          throw new Error(`feed: ${docs.stats().failed} of ${kept} documents did not parse`);
        ctx.log('feed read', { entries: tar.files, kept, filtered });
      } else if (shape === 'archive') {
        const git = source.pull?.git;
        if (!git) throw new Error(`source ${source.id} has no git config`);
        const include = git.include.map(globToRegExp);
        let kept = 0;
        let filtered = 0;
        const limits = archiveLimits(git);
        // Download first: a slow batch must not leave the connection idle until the host closes it.
        const tar = await withScratch(job.id, async (dir) => {
          const file = join(dir, 'archive.tar.gz');
          const t0 = Date.now();
          const got = await download(url, file, { ...net, gunzip: false, maxBytes: ARCHIVE_DOWNLOAD_BYTES });
          ctx.log('archive downloaded', { bytes: got.bytes, durationMs: Date.now() - t0 });
          const started = Date.now();
          return readTarGz(
            createReadStream(file),
            async (entry) => {
              const rel = entry.path.split('/').slice(1).join('/');
              const ext = /\.([A-Za-z0-9]+)$/.exec(rel)?.[1]?.toLowerCase();
              if (!rel || !ext || !DATA_EXTENSIONS.has(ext) || !include.some((re) => re.test(rel))) {
                filtered++;
                return;
              }
              if (++kept > limits.maxFiles) throw new Error('archive has too many files');
              docs.feed({ path: rel, status: 'added', text: await entry.text() });
              while (docs.pending() >= BATCH) await processBatch(docs.drain());
              if (kept % PROGRESS_EVERY === 0)
                ctx.log('archive progress', { files: kept, elapsedMs: Date.now() - started });
            },
            { maxTotalBytes: limits.maxBytes },
          );
        });
        oversize = 0;
        ctx.log('archive read', { entries: tar.files, kept, filtered, skipped: tar.skipped });
      } else {
        const git = source.pull?.git;
        if (!git) throw new Error(`source ${source.id} has no git config`);
        const marker = `/${git.repo}/`;
        const u = new URL(url);
        if (`${u.protocol}//${u.host}` !== GIT_FILE_HOST || !u.pathname.startsWith(marker))
          throw new Error('unexpected git file URL');
        // /<owner>/<name>/<sha>/<path…>
        const rest = u.pathname.slice(marker.length).split('/');
        const path = decodeURIComponent(rest.slice(1).join('/'));
        if (!path) throw new Error('unexpected git file URL');
        const res = (await fetchDocument(url, net)) as Response;
        const text = await readTextLimited(res);
        if (text === null) {
          oversize = 1;
          oversizeRefs = [path];
        } else docs.feed({ path, status: 'modified', text });
      }

      const stats = docs.stats();
      ctx.log('documents parsed', {
        documents: stats.docs,
        failed: stats.failed,
        skipped: stats.skipped,
        oversize,
      });
      if (oversize > 0) {
        // Until 17 Dec 2026 a job whose every document was over the limit threw, the cursor never moved, and
        // the source retried the same documents every run (Red Hat on staging). Skipped now, on record.
        ctx.log('oversize documents skipped', { oversize, refs: oversizeRefs.slice(0, 20) });
        await ctx.api.putObject(
          `${jobPrefix(job.id)}skipped.json`,
          JSON.stringify({
            reason: 'over the size limit',
            maxBytes: MAX_DOC_BYTES,
            count: oversize,
            refs: oversizeRefs,
          }),
          'application/json',
        );
      }
      docs.finish();
      const rest = docs.drain();
      for (let i = 0; i < rest.length; i += BATCH) await processBatch(rest.slice(i, i + BATCH));
    }
    ctx.log('parsed', { records: total });

    if (packageDropped > 0) {
      ctx.log('package rows left to the backfill', { rows: packageDropped + announceDropped, reason });
      // ti-api turns this into a pending marker on complete; the recovery pass of affected-backfill (started by
      // the collector's nightly cron) then sends the package rows of every record this job carried.
      await ctx.api.putObject(
        `${jobPrefix(job.id)}package-drop.json`,
        JSON.stringify({ rows: packageDropped, reason }),
        'application/json',
      );
    }
    if (announceDropped > 0 && packageDropped === 0)
      ctx.log('new_advisory changes dropped', { rows: announceDropped });
    ctx.log('linked', { rows: rows.length, docs: docsLinked, skipped });
    if (quietTotals.old + quietTotals.firstLoad + quietTotals.held > 0)
      ctx.log('changes.quiet', {
        event: 'changes.quiet',
        jobId: job.id,
        sourceId: source.id,
        ...quietTotals,
      });
    if (!hasRecords()) ctx.log('no records: no lake part');

    const { chunks } = await writeInbox(
      ctx.api,
      job.id,
      rows,
      now,
      reached
        ? { kind: 'timestamp', value: JSON.stringify(reached) }
        : builtAt
          ? { kind: 'timestamp', value: builtAt }
          : undefined,
    );
    ctx.log('inbox written', { chunks, rows: rows.length });
  };

  try {
    await load();
  } catch (err) {
    // Parts are written while the archive streams; a failed load must not leave them in the lake.
    for (const key of written) {
      try {
        await ctx.api.deleteObject(key);
      } catch {
        ctx.log('lake part cleanup failed', { key });
      }
    }
    if (written.length > 0) ctx.log('lake parts removed after failure', { parts: written.length });
    throw err;
  }
}

/** Downloads a source's input, parses it, links it into hot-set rows and writes the lake part and the inbox. */
export const run = (job: Job, ctx: JobContext, jobDeps: JobDeps = {}): Promise<void> =>
  runLoad(job, ctx, jobDeps, 'first-load');
