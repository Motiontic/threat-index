/**
 * Hot-set rule and change detection. D1 holds only the hot set; the full history lives
 * as Parquet in R2 `lake/`. A cold flaw is promoted the moment it becomes hot.
 */
import type { ChangeKind } from '@ti/core/changes';

export const HOT_SINCE = '2024-01-01';
export const EPSS_HOT = 0.1;
/**
 * Advisory sources whose own `published` date counts for the hot-set rule: a GitHub advisory published on or after
 * HOT_SINCE makes its entry hot, whether GitHub reviewed it (`github-advisory-db`) or it is a maintainer's own
 * repository advisory (`github-repo-advisories`, never reviewed). The linker limits this (link.ts): a GHSA-keyed entry always; a CVE-keyed entry only
 * when a record of that CVE is in view and CVE List has not rejected it, and never through a withdrawn GHSA. The
 * advisory's date never becomes the entry's `published` (docs/evidence/ghsa-2024-gap-2026-12-18.md).
 */
export const HOT_ADVISORY_SOURCES: ReadonlySet<string> = new Set([
  'github-advisory-db',
  'github-repo-advisories',
]);

export interface HotInput {
  published?: string | null;
  /** The earliest `published` among the hub's advisories from HOT_ADVISORY_SOURCES (hotAdvisoryPublished). */
  advisoryPublished?: string | null;
  kevAdded?: string | null;
  exploitPublic?: boolean;
  epss?: number | null;
}

export function isHot(v: HotInput): boolean {
  return (
    (!!v.published && v.published >= HOT_SINCE) ||
    (!!v.advisoryPublished && v.advisoryPublished >= HOT_SINCE) ||
    !!v.kevAdded ||
    !!v.exploitPublic ||
    (v.epss ?? 0) >= EPSS_HOT
  );
}

/** EPSS bands used for "jumped a band" alerts. */
export function epssBand(score: number): 0 | 1 | 2 | 3 {
  if (score < 0.01) return 0;
  if (score < 0.1) return 1;
  if (score < 0.5) return 2;
  return 3;
}

export type { ChangeKind };

export interface Change {
  kind: ChangeKind;
  entityKey: string;
  old: string | null;
  new: string | null;
}

export interface VulnState {
  key: string;
  kevAdded?: string | null;
  exploitPublic?: boolean;
  epss?: number | null;
  cvss?: number | null;
  fixed?: boolean;
}

/** Only the changes a customer would act on become alerts. */
export function detectChanges(before: VulnState | null, after: VulnState): Change[] {
  const out: Change[] = [];
  const key = after.key;
  if (!before?.kevAdded && after.kevAdded)
    out.push({ kind: 'newly_exploited', entityKey: key, old: null, new: after.kevAdded });
  if (!before?.exploitPublic && after.exploitPublic)
    out.push({ kind: 'public_exploit', entityKey: key, old: 'no', new: 'yes' });
  if (after.epss != null && (before?.epss == null || epssBand(before.epss) !== epssBand(after.epss))) {
    if (before?.epss != null)
      out.push({ kind: 'epss_band', entityKey: key, old: String(before.epss), new: String(after.epss) });
  }
  if (!before?.fixed && after.fixed)
    out.push({ kind: 'fix_released', entityKey: key, old: null, new: 'fixed' });
  if (before?.cvss != null && after.cvss != null && Math.abs(after.cvss - before.cvss) >= 1) {
    out.push({ kind: 'cvss_change', entityKey: key, old: String(before.cvss), new: String(after.cvss) });
  }
  return out;
}
