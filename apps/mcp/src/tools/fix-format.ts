import { FIX_CONFIDENCES, FIX_GRADES, FIX_ORIGINS, fixUrl, normaliseRepo } from '@ti/core/fix-commits';
import { canonicalEcosystem } from '@ti/core/packages';
import { FIX_KINDS } from '@ti/core/types';
import { clean } from '../clean';
import { arr, int, nstr, obj, str } from '../schema';

/**
 * Fix commits as agents see them (SPEC fix-commits, part C). Shared by the list of fixes and the entry answer.
 * Every plain string must come back unchanged from `clean()` and match its pattern. `repo` and `url` are links,
 * which `clean()` would remove, so they are held to something stricter: `repo` must be its own canonical form
 * (`normaliseRepo`) and `url` must be exactly the address MTI builds from it (`fixUrl`). An item that fails any
 * check is dropped whole.
 */

const KEY_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const SRC_RE = /^[a-z0-9_-]{1,64}$/;
const SHA_RE = /^[0-9a-f]{40}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})?)?$/;
const MAX_EVIDENCE = 20;
const MAX_ECOSYSTEMS = 20;

export interface FixOut {
  vulnKey: string;
  repo: string;
  sha: string | null;
  pr: number | null;
  url: string;
  origin: (typeof FIX_ORIGINS)[number];
  confidence: (typeof FIX_CONFIDENCES)[number];
  grade: (typeof FIX_GRADES)[number] | null;
  bisected: boolean;
  ecosystems: string[];
  published: string | null;
  firstSeen: string;
  evidence: { source: string; sourceId: string; kind: (typeof FIX_KINDS)[number] }[];
}

export const FIX_OUT_SCHEMA = obj({
  vulnKey: str(128),
  repo: str(300),
  sha: nstr(40),
  pr: int({ type: ['integer', 'null'] }),
  url: str(400),
  origin: { type: 'string', enum: [...FIX_ORIGINS] },
  confidence: { type: 'string', enum: [...FIX_CONFIDENCES] },
  grade: { type: ['string', 'null'], enum: [...FIX_GRADES, null] },
  bisected: { type: 'boolean' },
  ecosystems: arr(str(40), MAX_ECOSYSTEMS),
  published: nstr(40),
  firstSeen: str(40),
  evidence: arr(
    obj({ source: str(64), sourceId: str(128), kind: { type: 'string', enum: [...FIX_KINDS] } }),
    MAX_EVIDENCE,
  ),
});

const rec = (v: unknown): Record<string, unknown> =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

/** The string when it matches `re` and `clean()` leaves it as it is; otherwise null. */
function plain(v: unknown, re: RegExp, max: number): string | null {
  if (typeof v !== 'string' || !re.test(v)) return null;
  return clean(v, max) === v ? v : null;
}

/** One checked fix item, or null when anything about it is off. */
export function cleanFixItem(raw: unknown): FixOut | null {
  const x = rec(raw);
  const vulnKey = plain(x.vulnKey, KEY_RE, 128);
  if (!vulnKey) return null;

  if (typeof x.repo !== 'string' || normaliseRepo(x.repo) !== x.repo) return null;
  const repo = x.repo;

  const hasSha = x.sha !== undefined && x.sha !== null;
  const hasPr = x.pr !== undefined && x.pr !== null;
  if (hasSha === hasPr) return null;
  const sha = hasSha ? plain(x.sha, SHA_RE, 40) : null;
  const pr =
    hasPr && typeof x.pr === 'number' && Number.isInteger(x.pr) && x.pr >= 1 && x.pr <= 999_999_999
      ? x.pr
      : null;
  if (hasSha ? !sha : pr === null) return null;
  const url = fixUrl(repo, sha ? { sha } : { pr: pr as number });
  if (url === null || x.url !== url) return null;

  // An API from before fix-sources-cve sends no origin; it only ever served advisory rows.
  const origin = x.origin === undefined ? 'advisory' : FIX_ORIGINS.find((o) => o === x.origin);
  if (!origin) return null;
  const confidence = FIX_CONFIDENCES.find((c) => c === x.confidence);
  if (!confidence) return null;
  // An API from before the grades sends neither field: the item is ungraded and not marked bisected.
  const grade = x.grade === undefined || x.grade === null ? null : FIX_GRADES.find((g) => g === x.grade);
  if (grade === undefined) return null;
  if (x.bisected !== undefined && x.bisected !== true) return null;
  const bisected = x.bisected === true;
  const firstSeen = plain(x.firstSeen, DATE_RE, 40);
  if (!firstSeen) return null;
  const published =
    x.published === undefined || x.published === null ? null : plain(x.published, DATE_RE, 40);
  if (published === null && x.published !== undefined && x.published !== null) return null;

  const ecosystems = (Array.isArray(x.ecosystems) ? x.ecosystems : [])
    .filter((e): e is string => typeof e === 'string' && canonicalEcosystem(e) === e && clean(e, 40) === e)
    .slice(0, MAX_ECOSYSTEMS);

  const evidence = (Array.isArray(x.evidence) ? x.evidence : [])
    .flatMap((v) => {
      const e = rec(v);
      const source = plain(e.source, SRC_RE, 64);
      const sourceId = plain(e.sourceId, KEY_RE, 128);
      const kind = FIX_KINDS.find((k) => k === e.kind);
      return source && sourceId && kind ? [{ source, sourceId, kind }] : [];
    })
    .slice(0, MAX_EVIDENCE);
  // No record left to name it: nothing backs the item.
  if (evidence.length === 0) return null;

  return {
    vulnKey,
    repo,
    sha,
    pr,
    url,
    origin,
    confidence,
    grade,
    bisected,
    ecosystems,
    published,
    firstSeen,
    evidence,
  };
}

/** Checked items from a list, at most `max`. */
export function cleanFixItems(raw: unknown, max: number): FixOut[] {
  const out: FixOut[] = [];
  for (const v of Array.isArray(raw) ? raw : []) {
    if (out.length >= max) break;
    const item = cleanFixItem(v);
    if (item) out.push(item);
  }
  return out;
}
