import { deriveFixCommits, type FixCommitRow, type FixRefRow } from '@ti/core/fix-commits';
import { type InboxRow, MAX_ROWS_PER_CHUNK } from '@ti/core/inbox';
import { type DatabaseMap, writeRows } from '@ti/db/write';

/**
 * `fix_commits` is derived here, never sent in an inbox (SPEC fix-commits, part B). After a chunk's `fix_refs`
 * rows are written, every vulnerability they touch is recomputed from all its `fix_refs` rows, and the
 * difference is written at steady priority, so it is metered like any other write.
 */

/** Keys per SELECT: well under D1's 100 bound parameters. */
export const KEYS_PER_QUERY = 50;
const RECORDS_PER_QUERY = 45; // two parameters each

const recordOf = (row: Record<string, unknown>) => JSON.stringify([row.source, row.source_id]);

/**
 * The vulnerability keys a chunk's `fix_refs` rows touch: the keys its upserts carry, and the keys stored now for
 * every record it writes (a delete carries only the primary key, and an upsert may move a record to a new key).
 * Run before the chunk is written. Empty when the chunk has no `fix_refs` rows.
 */
export async function fixKeysTouched(dbs: DatabaseMap, rows: readonly InboxRow[]): Promise<string[]> {
  const keys = new Set<string>();
  const records = new Map<string, [unknown, unknown]>();
  for (const r of rows) {
    if (r.table !== 'fix_refs') continue;
    if (r.op === 'upsert' && typeof r.row.vuln_key === 'string') keys.add(r.row.vuln_key);
    records.set(recordOf(r.row), [r.row.source, r.row.source_id]);
  }
  if (records.size === 0) return [];
  const db = dbs.ti_advisories;
  if (!db) throw new Error('fix commits: ti_advisories is missing');
  const list = [...records.values()];
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < list.length; i += RECORDS_PER_QUERY) {
    const part = list.slice(i, i + RECORDS_PER_QUERY);
    stmts.push(
      db
        .prepare(
          `SELECT DISTINCT vuln_key FROM fix_refs WHERE (source, source_id) IN (VALUES ${part.map(() => '(?, ?)').join(', ')})`,
        )
        .bind(...part.flat()),
    );
  }
  for (const res of await db.batch<{ vuln_key: string }>(stmts))
    for (const row of res.results) keys.add(row.vuln_key);
  return [...keys].sort();
}

export interface DeriveResult {
  keys: number;
  upserts: number;
  deletes: number;
}

/** Recomputes `fix_commits` for these vulnerability keys and writes the difference. */
export async function deriveFixCommitsFor(
  dbs: DatabaseMap,
  vulnKeys: readonly string[],
  now: Date,
): Promise<DeriveResult> {
  const result: DeriveResult = { keys: vulnKeys.length, upserts: 0, deletes: 0 };
  if (vulnKeys.length === 0) return result;
  const db = dbs.ti_advisories;
  if (!db) throw new Error('fix commits: ti_advisories is missing');
  const at = now.toISOString();
  const writes: InboxRow[] = [];
  for (let i = 0; i < vulnKeys.length; i += KEYS_PER_QUERY) {
    const part = vulnKeys.slice(i, i + KEYS_PER_QUERY);
    const marks = part.map((_, j) => `?${j + 1}`).join(', ');
    const [refs, stored] = await db.batch<Record<string, unknown>>([
      db.prepare(`SELECT * FROM fix_refs WHERE vuln_key IN (${marks})`).bind(...part),
      db.prepare(`SELECT * FROM fix_commits WHERE vuln_key IN (${marks})`).bind(...part),
    ]);
    const refsBy = group(refs?.results ?? []);
    const storedBy = group(stored?.results ?? []);
    for (const key of part) {
      const plan = deriveFixCommits(
        key,
        (refsBy.get(key) ?? []) as unknown as FixRefRow[],
        (storedBy.get(key) ?? []) as unknown as FixCommitRow[],
        at,
      );
      for (const row of plan.upserts) writes.push({ table: 'fix_commits', op: 'upsert', row: { ...row } });
      for (const row of plan.deletes) writes.push({ table: 'fix_commits', op: 'delete', row: { ...row } });
      result.upserts += plan.upserts.length;
      result.deletes += plan.deletes.length;
    }
  }
  for (let i = 0; i < writes.length; i += MAX_ROWS_PER_CHUNK) {
    await writeRows(dbs, writes.slice(i, i + MAX_ROWS_PER_CHUNK), { priority: 'steady', now });
  }
  return result;
}

function group(rows: Record<string, unknown>[]): Map<string, Record<string, unknown>[]> {
  const by = new Map<string, Record<string, unknown>[]>();
  for (const r of rows) {
    const k = String(r.vuln_key);
    const list = by.get(k);
    if (list) list.push(r);
    else by.set(k, [r]);
  }
  return by;
}
