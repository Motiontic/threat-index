import type { FixItem } from '@ti/core/api';
import {
  atLeast,
  FIX_CONFIDENCES,
  FIX_GRADES,
  FIX_ORIGINS,
  type FixCommitRow,
  type FixConfidence,
  type FixGrade,
  type FixOrigin,
  fixUrl,
  normaliseRepo,
  parseRef,
  readEvidence,
} from '@ti/core/fix-commits';
import { canonicalEcosystem } from '@ti/core/packages';
import { parseStringArray } from './preview';
import { validId } from './resolve-key';

/**
 * `GET /v1/fixes` (SPEC fix-commits, part C): parameter parsing, the keyset cursor, the SQL, and the row → item
 * conversion with licence filtering. Pure code apart from `readFixRows`; the route is in routes/fixes.ts.
 */

export const DEFAULT_FIX_LIMIT = 100;
export const MAX_FIX_LIMIT = 500;
/** Fix commits shown on one entry or package record answer. */
export const ENTRY_FIX_COMMITS = 20;
/** Rows read for one entry's `fixCommits` before licence filtering. */
const ENTRY_SCAN = 100;
const MAX_CURSOR_CHARS = 1024;

export type FixKindFilter = 'commit' | 'pr' | 'any';
export type FixOriginFilter = FixOrigin | 'any';
export type FixGradeFilter = FixGrade | 'any';

export interface FixesParams {
  since?: string; // YYYY-MM-DD
  seenSince?: string; // normalised ISO time
  ecosystem?: string; // canonical
  minConfidence: FixConfidence;
  kind: FixKindFilter;
  /** Default `advisory`: a caller that never names an origin gets exactly the rows #80 served. */
  origin: FixOriginFilter;
  /** Default `any` (no filter). Naming a grade without an origin reads every origin. */
  grade: FixGradeFilter;
  vuln?: string; // valid id, not yet resolved
  limit: number;
  cursor?: FixCursor;
}

/** Keyset position: the sort column's value (published or first_seen) and the primary key of the last row. */
export interface FixCursor {
  mode: 'p' | 's'; // sorted by published, or by first_seen (seenSince)
  at: string | null; // null only in mode 'p' (a row with no published date)
  vulnKey: string;
  repo: string;
  ref: string;
}

export type FixesParse = { ok: true; params: FixesParams } | { ok: false; param: string };

/** The columns of `fix_commits` the routes read. */
export type FixDbRow = Pick<
  FixCommitRow,
  | 'vuln_key'
  | 'repo'
  | 'ref'
  | 'sha'
  | 'pr'
  | 'url'
  | 'origin'
  | 'confidence'
  | 'evidence'
  | 'ecosystems'
  | 'published'
  | 'first_seen'
> &
  // Read with every row; optional so a row shaped before the grades (tests, an old fixture) still converts.
  Partial<Pick<FixCommitRow, 'grade' | 'bisected'>>;
const COLS =
  'vuln_key, repo, ref, sha, pr, url, origin, confidence, grade, bisected, evidence, ecosystems, published, first_seen';

const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;
const TIME = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2}))?$/;
const KEY_TEXT = /^[\x21-\x7e]{1,200}$/;
/** A stored published or first_seen value: a date, optionally followed by a time. */
const CURSOR_AT = /^\d{4}-\d{2}-\d{2}[0-9A-Za-z:.+-]{0,30}$/;

function validDay(s: string): boolean {
  const m = DAY.exec(s);
  if (!m) return false;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  return d.toISOString().slice(0, 10) === s;
}

const b64uEncode = (text: string): string => {
  let bin = '';
  for (const b of new TextEncoder().encode(text)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const b64uDecode = (raw: string): string | null => {
  if (!/^[A-Za-z0-9_-]+$/.test(raw)) return null;
  try {
    const padded = raw.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4));
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(
      Uint8Array.from(bin, (ch) => ch.charCodeAt(0)),
    );
  } catch {
    return null;
  }
};

/**
 * Opaque, URL-safe cursor: base64url of five space-separated fields (mode, sort value or `-`, vuln key, repo
 * without `https://`, ref). None of the fields can hold a space. Kept short because the MCP server seals it
 * inside its own cursor.
 */
export function encodeFixCursor(cur: FixCursor): string {
  return b64uEncode(
    [cur.mode, cur.at ?? '-', cur.vulnKey, cur.repo.replace(/^https:\/\//, ''), cur.ref].join(' '),
  );
}

/** Null for anything that is not a cursor this module made: shape, mode, date, repo or ref. */
export function decodeFixCursor(raw: string): FixCursor | null {
  if (raw.length > MAX_CURSOR_CHARS) return null;
  const text = b64uDecode(raw);
  if (text === null) return null;
  const parts = text.split(' ');
  if (parts.length !== 5) return null;
  const [mode, atRaw, vulnKey, repoTail, ref] = parts as [string, string, string, string, string];
  if (mode !== 'p' && mode !== 's') return null;
  const at = atRaw === '-' ? null : atRaw;
  if (at === null ? mode !== 'p' : !CURSOR_AT.test(at)) return null;
  if (!KEY_TEXT.test(vulnKey)) return null;
  const repo = `https://${repoTail}`;
  if (normaliseRepo(repo) !== repo || !parseRef(ref)) return null;
  return { mode, at, vulnKey, repo, ref };
}

/**
 * Parses the query string of `GET /v1/fixes`. A repeated, empty or invalid parameter names itself in the
 * error. Unknown parameters are ignored.
 */
export function parseFixesParams(sp: URLSearchParams): FixesParse {
  const one = (name: string): string | null | undefined => {
    const all = sp.getAll(name);
    if (all.length > 1) return undefined;
    return all[0] ?? null;
  };
  const out: FixesParams = {
    minConfidence: 'medium',
    kind: 'commit',
    origin: 'advisory',
    grade: 'any',
    limit: DEFAULT_FIX_LIMIT,
  };

  const since = one('since');
  if (since !== null) {
    if (since === undefined || !validDay(since)) return { ok: false, param: 'since' };
    out.since = since;
  }

  const seen = one('seenSince');
  if (seen !== null) {
    if (seen === undefined || seen.length > 40 || !TIME.test(seen) || !validDay(seen.slice(0, 10)))
      return { ok: false, param: 'seenSince' };
    const t = new Date(seen);
    if (Number.isNaN(t.getTime())) return { ok: false, param: 'seenSince' };
    out.seenSince = t.toISOString();
  }

  const eco = one('ecosystem');
  if (eco !== null) {
    const canonical = eco === undefined ? null : canonicalEcosystem(eco);
    if (!canonical) return { ok: false, param: 'ecosystem' };
    out.ecosystem = canonical;
  }

  const min = one('minConfidence');
  if (min !== null) {
    const found = FIX_CONFIDENCES.find((c) => c === min);
    if (!found) return { ok: false, param: 'minConfidence' };
    out.minConfidence = found;
  }

  const kind = one('kind');
  if (kind !== null) {
    if (kind !== 'commit' && kind !== 'pr' && kind !== 'any') return { ok: false, param: 'kind' };
    out.kind = kind;
  }

  const origin = one('origin');
  if (origin !== null) {
    const found = origin === 'any' ? 'any' : FIX_ORIGINS.find((o) => o === origin);
    if (!found) return { ok: false, param: 'origin' };
    out.origin = found;
  }

  const grade = one('grade');
  if (grade !== null) {
    const found = grade === 'any' ? 'any' : FIX_GRADES.find((g) => g === grade);
    if (!found) return { ok: false, param: 'grade' };
    out.grade = found;
    // Gold and silver span origins: a grade without an origin reads them all.
    if (origin === null && found !== 'any') out.origin = 'any';
  }

  const vuln = one('vuln');
  if (vuln !== null) {
    const id = vuln === undefined ? null : validId(vuln);
    if (!id) return { ok: false, param: 'vuln' };
    out.vuln = id;
  }

  const limit = one('limit');
  if (limit !== null) {
    if (limit === undefined || !/^\d{1,3}$/.test(limit)) return { ok: false, param: 'limit' };
    const n = Number(limit);
    if (n < 1 || n > MAX_FIX_LIMIT) return { ok: false, param: 'limit' };
    out.limit = n;
  }

  const cursor = one('cursor');
  if (cursor !== null) {
    const cur = cursor === undefined ? null : decodeFixCursor(cursor);
    // A cursor is tied to the sort it was made for.
    if (!cur || cur.mode !== (out.seenSince ? 's' : 'p')) return { ok: false, param: 'cursor' };
    out.cursor = cur;
  }

  return { ok: true, params: out };
}

/**
 * The page query, fully parameterised: one row more than `limit` is read so the route knows whether a next
 * page exists. Sorted by (published, vuln_key, repo, ref), or (first_seen, …) with `seenSince`; both orders are
 * served by an index (secondary indexes of a WITHOUT ROWID table carry the primary key). SQLite sorts NULL
 * `published` first, and the keyset condition follows that order.
 */
export function fixesQuery(p: FixesParams, vulnKey: string | undefined): { sql: string; binds: unknown[] } {
  const binds: unknown[] = [];
  const arg = (v: unknown) => {
    binds.push(v);
    return `?${binds.length}`;
  };
  const where: string[] = [];
  if (p.since !== undefined) where.push(`published >= ${arg(p.since)}`);
  if (p.seenSince !== undefined) where.push(`first_seen >= ${arg(p.seenSince)}`);
  if (p.ecosystem !== undefined)
    where.push(`EXISTS (SELECT 1 FROM json_each(fix_commits.ecosystems) WHERE value = ${arg(p.ecosystem)})`);
  const allowed = FIX_CONFIDENCES.filter((c) => atLeast(c, p.minConfidence));
  where.push(`confidence IN (${allowed.map((c) => arg(c)).join(', ')})`);
  if (p.kind === 'commit') where.push('sha IS NOT NULL');
  if (p.kind === 'pr') where.push('pr IS NOT NULL');
  if (vulnKey !== undefined) where.push(`vuln_key = ${arg(vulnKey)}`);

  const col = p.seenSince !== undefined ? 'first_seen' : 'published';
  const cur = p.cursor;
  if (cur) {
    if (cur.at === null) {
      const k = [arg(cur.vulnKey), arg(cur.repo), arg(cur.ref)];
      where.push(`(published IS NOT NULL OR (vuln_key, repo, ref) > (${k.join(', ')}))`);
    } else {
      const k = [arg(cur.at), arg(cur.vulnKey), arg(cur.repo), arg(cur.ref)];
      where.push(`(${col}, vuln_key, repo, ref) > (${k.join(', ')})`);
    }
  }
  // After the cursor, so the earlier placeholders keep the numbers #80 gave them.
  if (p.origin !== 'any') where.push(`origin = ${arg(p.origin)}`);
  if (p.grade !== 'any') where.push(`grade = ${arg(p.grade)}`);
  const limit = arg(p.limit + 1);
  const sql = `SELECT ${COLS} FROM fix_commits WHERE ${where.join(' AND ')} ORDER BY ${col}, vuln_key, repo, ref LIMIT ${limit}`;
  return { sql, binds };
}

/** The cursor that continues after `row`. */
export function cursorAfter(p: FixesParams, row: FixDbRow): string {
  const mode = p.seenSince !== undefined ? 's' : 'p';
  return encodeFixCursor({
    mode,
    at: mode === 's' ? row.first_seen : row.published,
    vulnKey: row.vuln_key,
    repo: row.repo,
    ref: row.ref,
  });
}

/**
 * One API item from a stored row, keeping only evidence from visible sources. Null when no visible evidence is
 * left, or the row is malformed (it is then left out rather than shown half-checked).
 */
export function toFixItem(row: FixDbRow, visible: (source: string) => boolean): FixItem | null {
  const evidence = readEvidence(row.evidence).filter((e) => visible(e.source));
  if (evidence.length === 0) return null;
  const confidence = FIX_CONFIDENCES.find((c) => c === row.confidence);
  if (!confidence) return null;
  // A row read before migration 0007 has no origin: everything stored then was advisory.
  const origin =
    row.origin === undefined || row.origin === null ? 'advisory' : FIX_ORIGINS.find((o) => o === row.origin);
  if (!origin) return null;
  // A row stored before fix-sources-cve may hold a short SHA or a bare repo url: it is not served. The url is
  // rebuilt here, so a stored one never reaches a caller (SPEC fix-sources-cve, defects 1 and 3).
  const ref = parseRef(row.ref);
  if (!ref || ('sha' in ref ? row.sha !== ref.sha || row.pr !== null : row.pr !== ref.pr || row.sha !== null))
    return null;
  const url = fixUrl(row.repo, ref);
  if (url === null) return null;
  const grade =
    row.grade === undefined || row.grade === null ? null : FIX_GRADES.find((g) => g === row.grade);
  if (grade === undefined) return null;
  const item: FixItem = {
    vulnKey: row.vuln_key,
    repo: row.repo,
    url,
    origin,
    confidence,
    ecosystems: parseStringArray(row.ecosystems),
    firstSeen: row.first_seen,
    evidence,
  };
  if (grade) item.grade = grade;
  if (row.bisected === 1) item.bisected = true;
  if (row.sha !== null) item.sha = row.sha;
  if (row.pr !== null) item.pr = row.pr;
  if (row.published !== null) item.published = row.published;
  return item;
}

/** Every source named in the evidence of these rows (for `displayFor`). */
export const evidenceSources = (rows: readonly FixDbRow[]): string[] => [
  ...new Set(rows.flatMap((r) => readEvidence(r.evidence).map((e) => e.source))),
];

/**
 * The keys whose fix rows belong on the page of `key`: the key itself and the key the fix records with this id
 * were stored under. A GO or GHSA record with no CVE alias but one linked CVE page keys its fixes by that CVE
 * (SPEC fix-sources-cve, defect 4), so its own page still lists them. One read on the fix_refs primary key.
 */
export async function fixKeysFor(db: D1Database, key: string): Promise<string[]> {
  const rows =
    (
      await db
        .prepare(
          "SELECT DISTINCT vuln_key FROM fix_refs WHERE source IN ('osv', 'github-advisory-db', 'cve-list', 'nvd') AND source_id = ?1 LIMIT 5",
        )
        .bind(key)
        .all<{ vuln_key: string }>()
    ).results ?? [];
  return [...new Set([key, ...rows.map((r) => r.vuln_key)])];
}

/**
 * The fix rows of some vulnerabilities: advisory origin first, then cna_git, then patch_ref; inside an origin high
 * confidence first, then medium, then low; within one confidence
 * by published date, repo and ref. Reads up to 100 rows so licence filtering can still fill `max` items.
 */
export async function readFixRows(db: D1Database, vulnKeys: readonly string[]): Promise<FixDbRow[]> {
  const keys = [...new Set(vulnKeys)];
  if (keys.length === 0) return [];
  const res = await db
    .prepare(
      `SELECT ${COLS} FROM fix_commits WHERE vuln_key IN (SELECT value FROM json_each(?1))
       ORDER BY CASE origin WHEN 'advisory' THEN 0 WHEN 'cna_git' THEN 1 ELSE 2 END,
         CASE confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, published, repo, ref, vuln_key
       LIMIT ${ENTRY_SCAN}`,
    )
    .bind(JSON.stringify(keys))
    .all<FixDbRow>();
  return res.results ?? [];
}

/** At most `max` visible items from rows already in display order. */
export function fixItemsFrom(
  rows: readonly FixDbRow[],
  visible: (source: string) => boolean,
  max: number,
): FixItem[] {
  const out: FixItem[] = [];
  for (const r of rows) {
    if (out.length >= max) break;
    const item = toFixItem(r, visible);
    if (item) out.push(item);
  }
  return out;
}
