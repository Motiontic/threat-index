/** Whether one OSV-style `affected` row covers a version. Moved here from the API so `versions/` stays self-contained. */
import { baseEcosystem, type Ecosystem } from '../packages';
import { type Comparer, comparerFor, inRange, type RangeRow } from './index';

export interface VersionRules {
  inRange: typeof inRange;
  comparerFor: typeof comparerFor;
}
export const DEFAULT_RULES: VersionRules = { inRange, comparerFor };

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
