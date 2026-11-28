/**
 * Matching and upgrade advice for POST /v1/packages/check. Pure code. Version rules come in as a dependency
 * so tests can pass a toy comparer.
 */

import type { Ecosystem, Priority } from '@ti/core/packages';
import { type Comparer, comparerFor, inRange, type RangeRow } from '@ti/core/versions';
import { SOURCE_BY_ID } from '@ti/sources/registry';
import { baseEcosystem, validVersion } from './packages-input';
import type { AffectedRecordRow } from './packages-lookup';

export interface VersionRules {
  inRange: typeof inRange;
  comparerFor: typeof comparerFor;
}
export const DEFAULT_RULES: VersionRules = { inRange, comparerFor };

export const MAX_MATCHES_PER_PACKAGE = 50;
export const PRIORITY_ORDER: readonly Priority[] = ['fix_now', 'fix_soon', 'plan', 'note'];
export const priorityRank = (p: Priority): number => PRIORITY_ORDER.indexOf(p);

export const MALICIOUS_SOURCE = 'openssf-malicious-packages';

/** An OSV key such as "Debian:12" compares by its base ecosystem. */
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

const comparerOf = (rules: VersionRules, ecosystem: string): Comparer | null =>
  rules.comparerFor(baseEcosystem(ecosystem) as Ecosystem);

/**
 * Whether one `affected` row covers a version. A range row that starts at 0 and has no end covers every
 * version without a comparer (malicious-package records usually look like this).
 */
export function rowCovers(
  ecosystem: string,
  version: string,
  row: RangeRow,
  rules: VersionRules = DEFAULT_RULES,
): boolean | 'unsupported' {
  if (
    row.range_type !== 'EXACT' &&
    row.introduced === '0' &&
    row.fixed === null &&
    row.last_affected === null
  ) {
    return true;
  }
  return rules.inRange(baseEcosystem(ecosystem) as Ecosystem, version, row, comparerOf(rules, ecosystem));
}

export const isMaliciousRow = (r: AffectedRecordRow, vulnKind: string | null | undefined): boolean =>
  r.source === MALICIOUS_SOURCE || r.vuln_key.startsWith('MAL-') || vulnKind === 'mal' || r.malicious === 1;

// --- notes ---------------------------------------------------------------------------------------

export const NOTE = {
  suggestion: (v: string, source: string, id: string, date: string) =>
    `${v} fixes every match above, according to ${source} (${id}, updated ${date}). Confirm ${v} exists in the registry and isn't brand new before installing it, and check it for breaking changes.`,
  noFix: (id: string) => `No reviewed fix is listed for ${id}.`,
  malicious: (id: string) =>
    `${id} marks this package as malicious. Remove it rather than upgrading, and treat machines that installed it as exposed.`,
  candidateAffected: (v: string) => `${v} is listed as affected too, so no upgrade is suggested.`,
  candidateBlocked: (v: string, id: string) => `${v} is affected by ${id} too, so no upgrade is suggested.`,
  exposed: (checked: string) =>
    `This package is marked malicious: treat machines that installed ${checked} as exposed.`,
  rejected: (id: string, date: string, source: string, sourceId: string) =>
    `cve.org lists ${id} as rejected (its record was last updated ${date}); ${source} (${sourceId}) still lists it. No upgrade is suggested for a rejected record.`,
  steppedSuggestion: (v: string, cleared: string, first: string, source: string, id: string, date: string) =>
    `${v} fixes every match above, and also ${cleared}, which affects ${first}, according to ${source} (${id}, updated ${date}). Confirm ${v} exists in the registry and isn't brand new before installing it, and check it for breaking changes.`,
  cantCheck: (v: string, ecosystem: string) =>
    `MTI can't yet check ${v} against every listed range for ${ecosystem}, so no upgrade is suggested.`,
  cantOrder: (ecosystem: string) =>
    `MTI can't yet order ${ecosystem} versions, so it can't pick one version that fixes every match.`,
} as const;

// --- fix versions --------------------------------------------------------------------------------

export interface FixChoice {
  value: string;
  record: Pick<AffectedRecordRow, 'source' | 'source_id' | 'modified'>;
}

/**
 * `fixedIn` for one match: the `fixed` of the covering row, from reviewed full-display records only. Values
 * that fail the version grammar, or that the comparer puts at or below the checked version, are ignored.
 * Several distinct values give the highest by the comparer, or null when there is no comparer.
 */
export function fixedInFor(
  ecosystem: string,
  version: string,
  coveringRows: readonly AffectedRecordRow[],
  rules: VersionRules = DEFAULT_RULES,
): FixChoice | null {
  const comparer = comparerOf(rules, ecosystem);
  const found = new Map<string, FixChoice>();
  for (const row of coveringRows) {
    const f = row.fixed;
    if (f === null || row.reviewed !== 1 || !validVersion(ecosystem, f)) continue;
    if (comparer && (!comparer.valid(f) || comparer.compare(f, version) <= 0)) continue;
    if (!found.has(f)) found.set(f, { value: f, record: row });
  }
  const all = [...found.values()];
  if (all.length === 0) return null;
  if (all.length === 1) return all[0] as FixChoice;
  if (!comparer) return null;
  return all.reduce((a, b) => (comparer.compare(b.value, a.value) > 0 ? b : a));
}

export interface UpgradeMatch {
  id: string;
  malicious: boolean;
  fix: FixChoice | null;
  /** The match's key is a CVE that cve.org rejected. Such a match never chooses `upgradeTo`. */
  rejected?: { date: string; source: string; sourceId: string };
}

export interface UpgradeContext {
  /** False for a hidden source: its rows may stop a suggestion but are never named or used as a step. */
  visible?: (source: string) => boolean;
  /** Sources whose fix versions may be published (full display). Defaults to `visible`. */
  full?: (source: string) => boolean;
  /** Keys cve.org rejected: a row under one of them stops a suggestion. */
  rejectedKeys?: ReadonlySet<string>;
}

export const MAX_UPGRADE_STEPS = 5;

const sourceName = (id: string) => SOURCE_BY_ID.get(id)?.name ?? id;

/**
 * `upgradeTo` and its note for one package. `allRows` is every active row of the package from every source,
 * hidden ones included: they never appear in an answer, but they may stop a suggestion.
 */
export function pickUpgrade(
  ecosystem: string,
  version: string,
  allMatches: readonly UpgradeMatch[],
  allRows: readonly AffectedRecordRow[],
  rules: VersionRules = DEFAULT_RULES,
  ctx: UpgradeContext = {},
): { upgradeTo: string | null; upgradeNote: string | null } {
  const none = (upgradeNote: string | null) => ({ upgradeTo: null, upgradeNote });
  if (allMatches.length === 0) return none(null);
  const matches = allMatches.filter((m) => !m.rejected);
  if (matches.length === 0) {
    const r = (allMatches[0] as UpgradeMatch).rejected as NonNullable<UpgradeMatch['rejected']>;
    return none(NOTE.rejected(allMatches[0]?.id as string, r.date, sourceName(r.source), r.sourceId));
  }
  const unfixed = matches.filter((m) => m.fix === null);
  if (unfixed.length > 0) {
    const bad = unfixed.find((m) => m.malicious) ?? (unfixed[0] as UpgradeMatch);
    return none(bad.malicious ? NOTE.malicious(bad.id) : NOTE.noFix(bad.id));
  }
  const comparer = comparerOf(rules, ecosystem);
  const fixes = matches.map((m) => m.fix as FixChoice);
  const distinct = new Set(fixes.map((f) => f.value));
  let best = fixes[0] as FixChoice;
  if (distinct.size > 1) {
    if (!comparer) return none(NOTE.cantOrder(ecosystem));
    best = fixes.reduce((a, b) => (comparer.compare(b.value, a.value) > 0 ? b : a));
  }
  const visible = ctx.visible ?? (() => true);
  // A step's `fixed` is published in the answer, so it must come from a full-display source, like `fixedIn`.
  const full = ctx.full ?? visible;
  const rejectedKeys = ctx.rejectedKeys ?? new Set<string>();
  /** Whether a covering row lets the suggestion step to its `fixed`. */
  const stepOf = (row: AffectedRecordRow, candidate: string): string | null => {
    const f = row.fixed;
    if (!full(row.source) || row.reviewed !== 1 || rejectedKeys.has(row.vuln_key)) return null;
    if (f === null || !validVersion(ecosystem, f) || !comparer?.valid(f)) return null;
    return comparer.compare(f, candidate) > 0 ? f : null;
  };

  let candidate = best.value;
  let last: Pick<AffectedRecordRow, 'source' | 'source_id' | 'modified'> = best.record;
  const first = candidate;
  const cleared: string[] = [];
  for (let step = 0; ; step++) {
    let unsupported = false;
    const covering: AffectedRecordRow[] = [];
    for (const row of allRows) {
      const covers = rowCovers(ecosystem, candidate, row, rules);
      if (covers === true) covering.push(row);
      else if (covers === 'unsupported') unsupported = true;
    }
    if (covering.length === 0) {
      if (unsupported) return none(NOTE.cantCheck(candidate, ecosystem));
      break;
    }
    covering.sort((a, b) => cmp(a.vuln_key, b.vuln_key) || cmp(a.source_id, b.source_id));
    const steps = covering.map((row) => ({ row, to: stepOf(row, candidate) }));
    const blocker = steps.find((s) => s.to === null);
    if (blocker || step >= MAX_UPGRADE_STEPS) {
      const named = (blocker ? steps.filter((s) => s.to === null) : steps).find((s) => visible(s.row.source));
      return none(
        named ? NOTE.candidateBlocked(candidate, named.row.vuln_key) : NOTE.candidateAffected(candidate),
      );
    }
    let next = steps[0] as { row: AffectedRecordRow; to: string | null };
    for (const s of steps) if (comparer && comparer.compare(s.to as string, next.to as string) > 0) next = s;
    for (const s of steps) if (!cleared.includes(s.row.vuln_key)) cleared.push(s.row.vuln_key);
    candidate = next.to as string;
    last = next.row;
  }
  const note =
    cleared.length === 0
      ? NOTE.suggestion(candidate, sourceName(last.source), last.source_id, last.modified.slice(0, 10))
      : NOTE.steppedSuggestion(
          candidate,
          cleared.join(', '),
          first,
          sourceName(last.source),
          last.source_id,
          last.modified.slice(0, 10),
        );
  const exposed = matches.some((m) => m.malicious) ? ` ${NOTE.exposed(version)}` : '';
  return { upgradeTo: candidate, upgradeNote: `${note}${exposed}` };
}
