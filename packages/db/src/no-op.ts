import { AFFECTED_KEY_COLUMNS, affectedKeyOf, affectedUnchanged } from '@ti/core/affected-row';
import type { InboxRow } from '@ti/core/inbox';
import type { DatabaseName } from './databases';
import { TABLES } from './table-info';
import type { DatabaseMap } from './write';

/**
 * Rows a job chunk carries that would change nothing in D1, dropped by the loader before `writeRows` plans and
 * meters them. A sandbox cannot read these tables, so it sends every row it builds:
 *
 * - `vulnrichment` and `cpe_products` (rule `newer`): a row whose stored version is the same or newer is skipped by
 *   the upsert's `WHERE`, yet the meter counted it. On 18 Dec 2026 CVE List's 06:10 archive load sent 240,155
 *   such rows (one per CVE with a CISA-ADP container) and the meter rose 242,393.
 * - `affected` (plain upsert, no version column): a row equal to the stored one is rewritten with its indexes.
 *
 * Only upserts are dropped; deletes always go through. Versions only grow and stored rows are read just before
 * the write, so a row judged a no-op stays one.
 */

/** Tables checked by version: rule `newer`, no guard and no raise-on-tie flag, so the version alone decides. */
export const VERSION_CHECKED: readonly string[] = ['vulnrichment', 'cpe_products'];

/** D1 allows 100 bound parameters per statement. */
const MAX_PARAMS = 100;

export interface NoOpRead {
  db: DatabaseName;
  sql: string;
  params: unknown[];
  table: string;
}

export interface NoOpResult {
  rows: InboxRow[];
  /** Dropped rows by table. */
  dropped: Record<string, number>;
}

/** Statements that read what the filter needs: stored versions by key, stored `affected` rows by record. */
export function noOpReads(rows: readonly InboxRow[]): NoOpRead[] {
  const reads: NoOpRead[] = [];
  for (const table of VERSION_CHECKED) {
    const info = TABLES.get(table);
    if (!info?.versionColumn) continue;
    const pk = info.primaryKey;
    const keys = new Map<string, unknown[]>();
    for (const r of rows) {
      if (r.table !== table || r.op !== 'upsert') continue;
      const k = pk.map((c) => r.row[c] ?? null);
      keys.set(JSON.stringify(k), k);
    }
    const list = [...keys.values()];
    const per = Math.floor(MAX_PARAMS / pk.length);
    const tuple = `(${pk.map(() => '?').join(', ')})`;
    for (let i = 0; i < list.length; i += per) {
      const part = list.slice(i, i + per);
      reads.push({
        db: info.db,
        table,
        sql: `SELECT ${[...pk, info.versionColumn].join(', ')} FROM ${table} WHERE (${pk.join(', ')}) IN (VALUES ${part.map(() => tuple).join(', ')})`,
        params: part.flat(),
      });
    }
  }
  const records = new Map<string, [unknown, unknown]>();
  for (const r of rows)
    if (r.table === 'affected' && r.op === 'upsert')
      records.set(JSON.stringify([r.row.source, r.row.source_id]), [r.row.source, r.row.source_id]);
  const list = [...records.values()];
  const per = Math.floor(MAX_PARAMS / 2);
  for (let i = 0; i < list.length; i += per) {
    const part = list.slice(i, i + per);
    reads.push({
      db: 'ti_advisories',
      table: 'affected',
      sql: `SELECT * FROM affected WHERE (source, source_id) IN (VALUES ${part.map(() => '(?, ?)').join(', ')})`,
      params: part.flat(),
    });
  }
  return reads;
}

/** Drops the upserts that `stored` (rows from `noOpReads`, by table) shows would change nothing. Pure. */
export function dropNoOps(
  rows: readonly InboxRow[],
  stored: Readonly<Record<string, readonly Record<string, unknown>[]>>,
): NoOpResult {
  const byKey = new Map<string, Map<string, Record<string, unknown>>>();
  for (const table of VERSION_CHECKED) {
    const info = TABLES.get(table);
    if (!info) continue;
    byKey.set(
      table,
      new Map(
        (stored[table] ?? []).map((s) => [JSON.stringify(info.primaryKey.map((c) => s[c] ?? null)), s]),
      ),
    );
  }
  const affected = new Map((stored.affected ?? []).map((s) => [affectedKeyOf(s), s]));
  // A key the chunk touches more than once (two upserts, or an upsert and a delete) is never dropped: the rows apply
  // in order, so dropping one copy because it equals the stored row would let an earlier or later copy win instead.
  const seen = new Map<string, number>();
  const touch = (k: string) => seen.set(k, (seen.get(k) ?? 0) + 1);
  const keyOf = (r: InboxRow): string | undefined => {
    if (r.table === 'affected') return `affected\u0000${affectedKeyOf(r.row)}`;
    const info = VERSION_CHECKED.includes(r.table) ? TABLES.get(r.table) : undefined;
    return info
      ? `${r.table}\u0000${JSON.stringify(info.primaryKey.map((c) => r.row[c] ?? null))}`
      : undefined;
  };
  const recordOf = (r: InboxRow) =>
    `record\u0000${JSON.stringify([r.row.source ?? null, r.row.source_id ?? null])}`;
  for (const r of rows) {
    const k = keyOf(r);
    if (k) touch(k);
    // An `affected` delete may name only its record, so it guards every range of that record.
    if (r.table === 'affected' && r.op !== 'upsert') touch(recordOf(r));
  }
  const dropped: Record<string, number> = {};
  const out: InboxRow[] = [];
  for (const r of rows) {
    let noOp = false;
    const k = keyOf(r);
    const once = k !== undefined && seen.get(k) === 1 && !(r.table === 'affected' && seen.has(recordOf(r)));
    if (r.op === 'upsert' && once) {
      if (r.table === 'affected') {
        if (AFFECTED_KEY_COLUMNS.every((c) => r.row[c] !== undefined))
          noOp = affectedUnchanged(r.row, affected.get(affectedKeyOf(r.row)));
      } else {
        const info = TABLES.get(r.table);
        const map = byKey.get(r.table);
        const v = info?.versionColumn;
        if (info && map && v) {
          const have = map.get(JSON.stringify(info.primaryKey.map((c) => r.row[c] ?? null)));
          const next = r.row[v];
          // The upsert updates only when the incoming version is greater (sql.ts), so anything else is a no-op.
          noOp =
            have !== undefined &&
            typeof next === 'string' &&
            typeof have[v] === 'string' &&
            !(next > have[v]);
        }
      }
    }
    if (noOp) dropped[r.table] = (dropped[r.table] ?? 0) + 1;
    else out.push(r);
  }
  return { rows: out, dropped };
}

/** Reads what `dropNoOps` needs from D1 and drops the no-op upserts. One batch per database. */
export async function dropNoOpRows(dbs: DatabaseMap, rows: readonly InboxRow[]): Promise<NoOpResult> {
  const reads = noOpReads(rows);
  if (reads.length === 0) return { rows: [...rows], dropped: {} };
  const stored: Record<string, Record<string, unknown>[]> = {};
  const byDb = new Map<DatabaseName, NoOpRead[]>();
  for (const r of reads) {
    const list = byDb.get(r.db);
    if (list) list.push(r);
    else byDb.set(r.db, [r]);
  }
  for (const [name, list] of byDb) {
    const db = dbs[name];
    // No binding: nothing can be judged, so every row is written as before.
    if (!db) return { rows: [...rows], dropped: {} };
    const results = await db.batch<Record<string, unknown>>(
      list.map((r) => db.prepare(r.sql).bind(...r.params)),
    );
    results.forEach((res, i) => {
      const table = (list[i] as NoOpRead).table;
      const into = stored[table] ?? [];
      for (const row of res.results) into.push(row);
      stored[table] = into;
    });
  }
  return dropNoOps(rows, stored);
}
