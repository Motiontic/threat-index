/**
 * One `affected` row compared with the stored copy of the same key. The table is written with a plain upsert
 * (it has no version column), so a record whose `modified` moved rewrote every one of its ranges, changed or
 * not. On 18 Dec 2026 Ubuntu's 858 kernel records did that with 169,145 identical rows. The linker (Worker
 * runs) and the loader (job chunks) both drop a row this calls unchanged before it is planned or metered.
 */

/** The columns of an `affected` row outside its primary key (migrations/advisories/0002_package_data.sql). */
export const AFFECTED_VALUE_COLUMNS = [
  'vuln_key',
  'range_type',
  'introduced',
  'fixed',
  'last_affected',
  'versions',
] as const;

/** The primary key of `affected`. */
export const AFFECTED_KEY_COLUMNS = ['ecosystem', 'name', 'source', 'source_id', 'range_no'] as const;

/** NULL, a missing column and `undefined` are the same stored value. `introduced` defaults to '0'. */
function norm(column: string, v: unknown): unknown {
  if (v === undefined || v === null) return column === 'introduced' ? '0' : null;
  return v;
}

/** True when `stored` holds every value `incoming` would write: writing it again would change nothing. */
export function affectedUnchanged(
  incoming: Record<string, unknown>,
  stored: Record<string, unknown> | undefined,
): boolean {
  if (!stored) return false;
  for (const c of AFFECTED_VALUE_COLUMNS) if (norm(c, incoming[c]) !== norm(c, stored[c])) return false;
  return true;
}

/** The lookup key of an `affected` row: its primary key columns, in order. */
export const affectedKeyOf = (row: Record<string, unknown>): string =>
  JSON.stringify(AFFECTED_KEY_COLUMNS.map((c) => row[c] ?? null));
