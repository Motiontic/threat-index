import { type FixRefRow, normaliseRepo, parseRef, refOf } from '@ti/core/fix-commits';
import type { InboxRow } from '@ti/core/inbox';
import { canonicalEcosystem } from '@ti/core/packages';
import { type AdvisoryRecord, FIX_KINDS, type FixKind } from '@ti/core/types';
import { isoDate, text, vulnId } from './clean';

/**
 * `fix_refs` rows (SPEC fix-commits, part B) for one advisory record. Pure code: the linker and the
 * `fix-commits-backfill` job both call these, so the same record gives the same rows. The loader derives
 * `fix_commits` from them; nothing here writes that table.
 */

/** Sources whose parsers fill `AdvisoryRecord.fixes`; only these records are read and written. */
export const FIX_SOURCES: ReadonlySet<string> = new Set([
  'osv',
  'github-advisory-db',
  'github-repo-advisories',
  'cve-list',
  'nvd',
]);

export const FIX_REF_KEY = ['source', 'source_id', 'repo', 'ref'] as const;
export const FIX_REF_COLUMNS = [
  ...FIX_REF_KEY,
  'vuln_key',
  'kind',
  'ecosystem',
  'published',
  'record_modified',
  'cves',
] as const;

/** CVE List and NVD records are each one CVE. */
const ONE_CVE_SOURCES: ReadonlySet<string> = new Set(['cve-list', 'nvd']);

const keyOf = (row: Record<string, unknown>): string => JSON.stringify(FIX_REF_KEY.map((c) => row[c]));

function firstEcosystem(r: AdvisoryRecord): string | null {
  for (const a of r.affected ?? []) {
    if (!a || typeof a.ecosystem !== 'string') continue;
    const colon = a.ecosystem.indexOf(':');
    const base = canonicalEcosystem(colon === -1 ? a.ecosystem : a.ecosystem.slice(0, colon));
    if (base) return base;
  }
  return null;
}

/** The record's rows. Empty unless the record is active and from a fix source. */
export function fixRefRows(r: AdvisoryRecord): FixRefRow[] {
  const source = text(r.source);
  const sourceId = vulnId(r.sourceId);
  const modified = typeof r.modified === 'string' && r.modified !== '' ? r.modified : null;
  // A record with no CVE alias but one linked CVE page keys its fixes by that CVE (defect 4).
  const vulnKey = vulnId(r.vulnKey ?? r.fixVulnKey ?? r.sourceId) ?? sourceId;
  if (!source || !FIX_SOURCES.has(source) || !sourceId || !modified || !vulnKey) return [];
  if (r.status !== 'active' || r.malicious === true) return [];
  const ecosystem = firstEcosystem(r);
  const published = isoDate(r.published);
  const rows = new Map<string, FixRefRow>();
  for (const f of r.fixes ?? []) {
    if (!f || typeof f !== 'object' || !FIX_KINDS.includes(f.kind as FixKind)) continue;
    if (typeof f.repo !== 'string' || normaliseRepo(f.repo) !== f.repo) continue;
    let ref: string;
    try {
      ref = refOf(f);
    } catch {
      continue;
    }
    const parsed = parseRef(ref);
    if (!parsed || 'pr' in parsed !== (f.kind === 'pr')) continue;
    const row: FixRefRow = {
      source,
      source_id: sourceId,
      repo: f.repo,
      ref,
      vuln_key: vulnKey,
      kind: f.kind,
      ecosystem,
      published,
      record_modified: modified,
      cves: ONE_CVE_SOURCES.has(source) ? 1 : typeof r.cveCount === 'number' ? r.cveCount : null,
    };
    const k = keyOf(row as unknown as Record<string, unknown>);
    if (!rows.has(k)) rows.set(k, row);
  }
  return [...rows.values()];
}

const same = (a: Record<string, unknown>, b: Record<string, unknown>) =>
  FIX_REF_COLUMNS.every((c) => (a[c] ?? null) === (b[c] ?? null));

/**
 * Inbox rows that make the stored rows of one record equal `rows`: upserts for new or changed rows, then deletes
 * for stored keys `rows` no longer has. Nothing when they are already equal, so a re-run writes nothing.
 * `stored` is every stored `fix_refs` row of the record (all columns).
 */
export function fixRefWrites(rows: readonly FixRefRow[], stored: readonly object[]): InboxRow[] {
  const storedBy = new Map((stored as readonly Record<string, unknown>[]).map((s) => [keyOf(s), s]));
  const keep = new Set<string>();
  const out: InboxRow[] = [];
  for (const row of rows) {
    const r = row as unknown as Record<string, unknown>;
    const k = keyOf(r);
    keep.add(k);
    const prev = storedBy.get(k);
    if (prev && same(prev, r)) continue;
    out.push({ table: 'fix_refs', op: 'upsert', row: { ...r } });
  }
  for (const [k, s] of storedBy) {
    if (keep.has(k)) continue;
    out.push({ table: 'fix_refs', op: 'delete', row: Object.fromEntries(FIX_REF_KEY.map((c) => [c, s[c]])) });
  }
  return out;
}
