import type { WritePriority } from '@ti/core/budget';
import type { InboxRow } from '@ti/core/inbox';
import type { DatabaseName } from './databases';
import { type DeriveResult, deriveFixCommitsFor, fixKeysTouched } from './fix-commits';
import { type DatabaseMap, type WriteResult as RowsResult, writeRowsOnly } from './write-rows';

export { type DatabaseMap, DataWriteError } from './write-rows';

const BINDINGS: Record<string, DatabaseName> = {
  DB_CONTROL: 'ti_control',
  DB_VULNS: 'ti_vulns',
  DB_ADVISORIES: 'ti_advisories',
  DB_SIGNALS: 'ti_signals',
  DB_WORLD: 'ti_world',
  DB_USERS: 'ti_users',
};

/** Maps DB_CONTROL → ti_control, DB_VULNS → ti_vulns, and so on, from a Worker's env. */
export function databasesFromEnv(env: Record<string, unknown>): DatabaseMap {
  const map: DatabaseMap = {};
  for (const [binding, name] of Object.entries(BINDINGS)) {
    const db = env[binding];
    if (db) map[name] = db as D1Database;
  }
  return map;
}

export interface WriteResult extends RowsResult {
  /** Set when the rows held `fix_refs` and were written: what deriving `fix_commits` for their vulns did. */
  fixes?: DeriveResult;
}

/**
 * Routes each row to its database, writes newer-wins upserts and deletes within the statement and
 * bound-parameter limits, and counts every row in the ti_control budget. Steady writes always proceed;
 * first-load writes stop at the daily cap and return `deferred: true` without writing.
 *
 * When the rows hold `fix_refs`, `fix_commits` is then derived for every vulnerability they touch
 * (`deriveFixCommitsFor`, steady priority, metered like any write). This is the one place that happens, so the
 * loader's chunks and the collector's in-Worker steps keep `fix_commits` in step the same way. A deferred write
 * derives nothing; a derive failure throws after the `fix_refs` rows are written, and a retry of the same rows
 * derives again.
 *
 * Every rule is idempotent, so after a failure a retry is safe. Rows that "newer wins" skips still
 * count, so the meter errs high.
 */
export async function writeRows(
  dbs: DatabaseMap,
  rows: InboxRow[],
  opts: {
    priority: WritePriority;
    now?: Date /** Defaults to FIRST_LOAD_DAILY_CAP. */;
    firstLoadCap?: number;
  },
): Promise<WriteResult> {
  // Read before the write: deletes carry no vuln_key, and an upsert may move a record to a new key.
  const fixKeys = await fixKeysTouched(dbs, rows);
  const result = await writeRowsOnly(dbs, rows, opts);
  if (result.deferred || fixKeys.length === 0) return result;
  return { ...result, fixes: await deriveFixCommitsFor(dbs, fixKeys) };
}
