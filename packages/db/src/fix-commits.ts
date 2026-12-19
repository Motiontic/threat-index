import { deriveFixCommits, type FixCommitRow, type FixRefRow } from '@ti/core/fix-commits';
import { type InboxRow, MAX_ROWS_PER_CHUNK } from '@ti/core/inbox';
import { type DatabaseMap, writeRowsOnly } from './write-rows';

/**
 * `fix_commits` is derived here, never sent in an inbox (SPEC fix-commits, part B). `writeRows` (./write) calls this
 * after any rows holding `fix_refs` are written, from the loader's chunks and the collector's in-Worker steps alike:
 * every vulnerability they touch is recomputed from all its `fix_refs` rows, and the difference is written at steady
 * priority, so it is metered like any other write. scripts/fix-commits-derive.mjs runs the same derive over stored
 * rows (the backfill for rows the collector wrote before it derived).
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
  /** Read-derive-write rounds run; more than one means another loader changed the same keys meanwhile. */
  rounds: number;
}

/**
 * Rounds before giving up. Each round reads the current `fix_refs` and `fix_commits`, derives and writes the
 * difference; the next round checks that nothing changed in between. A round that finds nothing to write ends
 * the loop, so with no concurrent loader this is one round, or two when there were writes.
 */
export const MAX_DERIVE_ROUNDS = 4;

/**
 * Recomputes `fix_commits` for these vulnerability keys and writes the difference, until a re-read finds
 * nothing left to write. Loaders and collector steps run several writes at once, so another chunk's derive can write a plan read
 * before this chunk's `fix_refs` landed (or the reverse); checking again after every write means the last
 * loader to write also re-reads after its own write, so the rows converge on the stored `fix_refs`.
 * `clock` is read just before each write, so `first_seen` is never earlier than the moment the row can become
 * visible to a reader (pollers still overlap their `seenSince`; see docs/fix-commits.md).
 * Throws when the rows have not settled after MAX_DERIVE_ROUNDS; the caller's write is then retried.
 */
export async function deriveFixCommitsFor(
  dbs: DatabaseMap,
  vulnKeys: readonly string[],
  clock: () => Date = () => new Date(),
  /** The derive is a backfill job's: its writes also count in `bulk_writes` (writeRows' `bulk`). */
  bulk = false,
): Promise<DeriveResult> {
  const result: DeriveResult = { keys: vulnKeys.length, upserts: 0, deletes: 0, rounds: 0 };
  if (vulnKeys.length === 0) return result;
  const db = dbs.ti_advisories;
  if (!db) throw new Error('fix commits: ti_advisories is missing');
  let pending: readonly string[] = vulnKeys;
  while (pending.length > 0) {
    if (result.rounds >= MAX_DERIVE_ROUNDS) {
      // One last read-only round: the last write may already have settled the rows.
      const check = await deriveRound(db, dbs, pending, clock, false, bulk);
      if (check.written.length === 0) break;
      throw new Error(
        `fix commits: ${check.written.length} keys still changing after ${MAX_DERIVE_ROUNDS} rounds`,
      );
    }
    result.rounds++;
    const round = await deriveRound(db, dbs, pending, clock, true, bulk);
    result.upserts += round.upserts;
    result.deletes += round.deletes;
    // Only keys that were written can have been raced; the others already match the stored fix_refs.
    pending = round.written;
  }
  return result;
}

export interface FixCommitPlanFor {
  key: string;
  upserts: FixCommitRow[];
  deletes: object[];
  /** The sources of the key's `fix_refs` rows (for counts; the derive itself does not use them). */
  sources: string[];
  /** What the plan was made from: the key's `fix_refs` and stored `fix_commits` rows (for the backfill's counts). */
  refs: FixRefRow[];
  stored: FixCommitRow[];
}

/**
 * What a derive would write for these keys now: one entry per key whose stored `fix_commits` differ from what its
 * `fix_refs` give. Reads only. The derive below writes these plans; the backfill's dry run counts them.
 */
export async function planFixCommitsFor(
  dbs: DatabaseMap,
  vulnKeys: readonly string[],
): Promise<FixCommitPlanFor[]> {
  const db = dbs.ti_advisories;
  if (!db) throw new Error('fix commits: ti_advisories is missing');
  return planRound(db, vulnKeys);
}

async function planRound(db: D1Database, vulnKeys: readonly string[]): Promise<FixCommitPlanFor[]> {
  const plans: FixCommitPlanFor[] = [];
  for (let i = 0; i < vulnKeys.length; i += KEYS_PER_QUERY) {
    const part = vulnKeys.slice(i, i + KEYS_PER_QUERY);
    const marks = part.map((_, j) => `?${j + 1}`).join(', ');
    // One batch is one transaction, so the two reads see the same moment.
    const [refs, stored] = await db.batch<Record<string, unknown>>([
      db.prepare(`SELECT * FROM fix_refs WHERE vuln_key IN (${marks})`).bind(...part),
      db.prepare(`SELECT * FROM fix_commits WHERE vuln_key IN (${marks})`).bind(...part),
    ]);
    const refsBy = group(refs?.results ?? []);
    const storedBy = group(stored?.results ?? []);
    for (const key of part) {
      const keyRefs = (refsBy.get(key) ?? []) as unknown as FixRefRow[];
      const keyStored = (storedBy.get(key) ?? []) as unknown as FixCommitRow[];
      const plan = deriveFixCommits(key, keyRefs, keyStored, STAMP);
      if (plan.upserts.length + plan.deletes.length > 0)
        plans.push({
          key,
          ...plan,
          sources: [...new Set(keyRefs.map((r) => r.source))].sort(),
          refs: keyRefs,
          stored: keyStored,
        });
    }
  }
  return plans;
}

async function deriveRound(
  db: D1Database,
  dbs: DatabaseMap,
  vulnKeys: readonly string[],
  clock: () => Date,
  write: boolean,
  bulk: boolean,
): Promise<{ upserts: number; deletes: number; written: string[] }> {
  const out = { upserts: 0, deletes: 0, written: [] as string[] };
  const plans = await planRound(db, vulnKeys);
  if (plans.length === 0) return out;
  if (!write) return { ...out, written: plans.map((p) => p.key) };
  const now = clock();
  const at = now.toISOString();
  const writes: InboxRow[] = [];
  for (const p of plans) {
    for (const row of p.upserts) {
      // first_seen kept from the stored row stays; a new row and changed_at take the time of this write.
      // `reachable` is never written here: only the reachability job (apps/collector/src/fix-reach.ts) sets it, and a
      // derive that read the row before the job wrote it must not put the old value back. A new row gets NULL.
      const { reachable: _kept, ...rest } = row;
      const stamped = { ...rest, changed_at: at, first_seen: row.first_seen === STAMP ? at : row.first_seen };
      writes.push({ table: 'fix_commits', op: 'upsert', row: stamped });
    }
    for (const row of p.deletes) writes.push({ table: 'fix_commits', op: 'delete', row: { ...row } });
    out.upserts += p.upserts.length;
    out.deletes += p.deletes.length;
    out.written.push(p.key);
  }
  for (let i = 0; i < writes.length; i += MAX_ROWS_PER_CHUNK) {
    await writeRowsOnly(dbs, writes.slice(i, i + MAX_ROWS_PER_CHUNK), { priority: 'steady', now, bulk });
  }
  return out;
}

/** Placeholder time handed to deriveFixCommits; replaced by the clock reading taken just before the write. */
const STAMP = '\u0000derive';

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
