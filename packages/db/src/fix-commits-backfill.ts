import {
  type DeriveResult,
  deriveFixCommitsFor,
  type FixCommitPlanFor,
  KEYS_PER_QUERY,
  planFixCommitsFor,
} from './fix-commits';
import type { DatabaseMap } from './write';

/**
 * The one-off backfill for `fix_refs` written without their `fix_commits` (scripts/fix-commits-derive.mjs). Until
 * 19 Dec 2026 only the loader derived `fix_commits`; the collector's in-Worker steps wrote `fix_refs` and stopped, so
 * every row a Worker source wrote (github-repo-advisories, and the incremental osv, github-advisory-db, cve-list and
 * nvd runs) is missing its commit or holds a stale grade. This runs the derive the Workers run
 * (`planFixCommitsFor`, `deriveFixCommitsFor`: same guards, grading and D1 meter) over the stored rows, from a
 * laptop, through `wrangler d1 execute --remote`. Nothing here touches node APIs: the script passes `exec`.
 */

/** One wrangler call: runs the statements (joined with `;`) and gives one result per statement, in order. */
export type Exec = (
  db: string,
  sql: string,
) => Promise<Array<{ results?: Record<string, unknown>[]; meta?: { changes?: number } }>>;

/**
 * Over this, one call's SQL is refused rather than risk the command-line limit (macOS ARG_MAX is 1 MiB with the
 * environment) or a D1 statement limit; send fewer keys per call.
 */
export const MAX_SQL_BYTES = 100_000;

/** A SQL literal for a bound value. Strings are quoted with '' doubled, the only escape SQLite string literals have. */
export function sqlLiteral(v: unknown): string {
  if (v === null || v === undefined) return 'NULL';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error(`cannot inline ${v}`);
    return String(v);
  }
  if (typeof v === 'bigint') return String(v);
  if (typeof v === 'boolean') return v ? '1' : '0';
  if (typeof v === 'string') {
    if (v.includes('\u0000')) throw new Error('cannot inline a string holding NUL');
    return `'${v.replaceAll("'", "''")}'`;
  }
  throw new Error(`cannot inline a ${typeof v}`);
}

/**
 * Replaces `?NNN` and bare `?` placeholders with literals, outside quoted strings and identifiers. A bare `?` takes the
 * number after the largest used so far, as SQLite numbers them.
 */
export function inlineParams(sql: string, params: readonly unknown[]): string {
  let out = '';
  let max = 0;
  const used = new Set<number>();
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i] as string;
    if (ch === "'" || ch === '"') {
      const end = closing(sql, i, ch);
      out += sql.slice(i, end + 1);
      i = end;
      continue;
    }
    if (ch !== '?') {
      out += ch;
      continue;
    }
    let j = i + 1;
    while (j < sql.length && /[0-9]/.test(sql[j] as string)) j++;
    const n = j > i + 1 ? Number(sql.slice(i + 1, j)) : max + 1;
    if (n < 1 || n > params.length)
      throw new Error(`placeholder ?${n} has no parameter (${params.length} given)`);
    max = Math.max(max, n);
    used.add(n);
    out += sqlLiteral(params[n - 1]);
    i = j - 1;
  }
  if (used.size !== params.length) throw new Error(`${params.length} parameters given, ${used.size} used`);
  return out;
}

function closing(sql: string, start: number, quote: string): number {
  for (let i = start + 1; i < sql.length; i++) {
    if (sql[i] !== quote) continue;
    if (sql[i + 1] === quote) i++;
    else return i;
  }
  throw new Error('unterminated quote in SQL');
}

/** A D1Database over `exec`, enough for the derive and the budget: prepare/bind, first, all, run and batch. */
export function execD1(exec: Exec, db: string): D1Database {
  const many = async (sqls: string[]): Promise<D1Result[]> => {
    const sql = sqls.join(';\n');
    if (new TextEncoder().encode(sql).length > MAX_SQL_BYTES)
      throw new Error(`one call's SQL is over ${MAX_SQL_BYTES} bytes; use fewer keys per call`);
    const res = await exec(db, sql);
    if (res.length !== sqls.length) throw new Error(`${sqls.length} statements sent, ${res.length} results`);
    return res.map(
      (r) =>
        ({
          results: r.results ?? [],
          success: true,
          meta: { changes: r.meta?.changes ?? 0 },
        }) as unknown as D1Result,
    );
  };
  const statement = (text: string, params: unknown[] = []) => {
    const sql = () => inlineParams(text, params);
    const s = {
      sql,
      bind: (...p: unknown[]) => statement(text, p),
      all: async () => (await many([sql()]))[0],
      run: async () => (await many([sql()]))[0],
      first: async (col?: string) => {
        const row = ((await many([sql()]))[0]?.results ?? [])[0] as Record<string, unknown> | undefined;
        if (!row) return null;
        return col === undefined ? row : (row[col] ?? null);
      },
    };
    return s;
  };
  return {
    prepare: (text: string) => statement(text),
    batch: (stmts: Array<{ sql: () => string }>) => many(stmts.map((s) => s.sql())),
  } as unknown as D1Database;
}

export interface Gains {
  /** `fix_commits` rows written (new or changed). */
  upserts: number;
  /** Of those, rows with no stored row before. */
  newRows: number;
  /** Rows that become gold, or silver, and were not that grade (or better) before. */
  gold: number;
  silver: number;
  /** Rows whose grade drops (gold to silver or none, silver to none). */
  downgraded: number;
}

export interface SourceCounts extends Gains {
  /** Keys with a row of this source whose `fix_commits` would change. A key with two sources counts in both. */
  keys: number;
  /** This source's `fix_refs` rows that have no `fix_commits` row now and get one from this run. */
  refsDerived: number;
}

export interface BackfillPlan extends Gains {
  keysRead: number;
  keys: string[];
  deletes: number;
  /** Per source of the `fix_refs` naming each row; a row named by two sources counts in both. */
  bySource: Record<string, SourceCounts>;
}

const bare = (repo: string) => repo.replace(/\.git$/, '');
const commitOf = (r: { repo: string; ref: string }) => `${bare(r.repo)} ${r.ref}`;
const GRADE_RANK: Record<string, number> = { gold: 2, silver: 1 };
const rank = (g: string | null | undefined) => (g ? (GRADE_RANK[g] ?? 0) : 0);

/** Runs `fn` over `items` with at most `n` running at once; results in item order. */
async function pool<T, R>(items: readonly T[], n: number, fn: (t: T, i: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i] as T, i);
    }
  });
  await Promise.all(workers);
  return out;
}

/**
 * Every vuln key with `fix_refs`, in key order: only those with a row of `source` when given, and none that has a row
 * of an `exclude` source. A derive reads every `fix_refs` row of a key, so leaving a source out leaves out every key
 * it names, other sources' rows of those keys included.
 */
export async function fixRefKeys(
  db: D1Database,
  opts: { source?: string; exclude?: readonly string[] } = {},
  page = 20_000,
): Promise<string[]> {
  const keys: string[] = [];
  const exclude = opts.exclude ?? [];
  let after = '';
  for (;;) {
    const params: unknown[] = [after];
    const where = ['vuln_key > ?1'];
    if (opts.source) {
      params.push(opts.source);
      where.push(`source = ?${params.length}`);
    }
    if (exclude.length > 0) {
      params.push(JSON.stringify(exclude));
      where.push(
        `vuln_key NOT IN (SELECT vuln_key FROM fix_refs WHERE source IN (SELECT value FROM json_each(?${params.length})))`,
      );
    }
    const rows = (
      await db
        .prepare(
          `SELECT DISTINCT vuln_key FROM fix_refs WHERE ${where.join(' AND ')} ORDER BY vuln_key LIMIT ${page}`,
        )
        .bind(...params)
        .all<{ vuln_key: string }>()
    ).results;
    for (const r of rows) keys.push(r.vuln_key);
    if (rows.length < page) return keys;
    after = rows[rows.length - 1]?.vuln_key as string;
  }
}

/** Reads and plans every key; writes nothing. `progress` is called after each part. */
export async function planBackfill(
  dbs: DatabaseMap,
  keys: readonly string[],
  opts: { concurrency?: number; progress?: (done: number, total: number) => void } = {},
): Promise<BackfillPlan> {
  const parts: string[][] = [];
  for (let i = 0; i < keys.length; i += KEYS_PER_QUERY) parts.push(keys.slice(i, i + KEYS_PER_QUERY));
  let done = 0;
  const plans = (
    await pool(parts, opts.concurrency ?? 6, async (part) => {
      const p = await planFixCommitsFor(dbs, part);
      opts.progress?.(++done, parts.length);
      return p;
    })
  ).flat();
  return summarise(keys.length, plans);
}

export function summarise(keysRead: number, plans: readonly FixCommitPlanFor[]): BackfillPlan {
  const zero = (): Gains => ({ upserts: 0, newRows: 0, gold: 0, silver: 0, downgraded: 0 });
  const out: BackfillPlan = { keysRead, keys: [], deletes: 0, bySource: {}, ...zero() };
  const counts = (source: string): SourceCounts => {
    const c = out.bySource[source] ?? { keys: 0, refsDerived: 0, ...zero() };
    out.bySource[source] = c;
    return c;
  };
  for (const p of plans) {
    out.keys.push(p.key);
    out.deletes += p.deletes.length;
    for (const source of p.sources) counts(source).keys++;
    const stored = new Map(p.stored.map((r) => [commitOf(r), r]));
    const upserted = new Set<string>();
    for (const u of p.upserts) {
      const c = commitOf(u);
      upserted.add(c);
      const before = stored.get(c);
      const g: Gains = {
        upserts: 1,
        newRows: before ? 0 : 1,
        gold: u.grade === 'gold' && rank(before?.grade) < 2 ? 1 : 0,
        silver: u.grade === 'silver' && rank(before?.grade) < 1 ? 1 : 0,
        downgraded: rank(u.grade) < rank(before?.grade) ? 1 : 0,
      };
      const naming = new Set(p.refs.filter((r) => commitOf(r) === c).map((r) => r.source));
      for (const t of [out, ...[...naming].map(counts)]) {
        t.upserts += g.upserts;
        t.newRows += g.newRows;
        t.gold += g.gold;
        t.silver += g.silver;
        t.downgraded += g.downgraded;
      }
    }
    for (const r of p.refs) {
      const c = commitOf(r);
      if (!stored.has(c) && upserted.has(c)) counts(r.source).refsDerived++;
    }
  }
  return out;
}

/** Why a plan may not be applied: it would delete rows or lower a grade. Empty when it may. */
export function applyBlockers(plan: Pick<BackfillPlan, 'deletes' | 'downgraded'>): string[] {
  const out: string[] = [];
  if (plan.deletes > 0) out.push(`${plan.deletes} fix_commits rows would be deleted`);
  if (plan.downgraded > 0)
    out.push(`${plan.downgraded} fix_commits rows would lose their grade or drop a tier`);
  return out;
}

/** Keys per derive in the apply: a few rows each, so one write stays well under MAX_SQL_BYTES. */
export const APPLY_KEYS_PER_CALL = 20;

/**
 * Derives `fix_commits` for the planned keys, `perCall` keys a derive, one derive at a time. Each batch is planned again
 * just before it is derived and refused (nothing of it written) if it would delete a row or lower a grade: the backfill
 * only adds and raises, and a plan that changed since the dry run in that way needs a person to look.
 */
export async function applyBackfill(
  dbs: DatabaseMap,
  keys: readonly string[],
  opts: { perCall?: number; progress?: (done: number, total: number, r: DeriveResult) => void } = {},
): Promise<DeriveResult> {
  const per = opts.perCall ?? APPLY_KEYS_PER_CALL;
  const total: DeriveResult = { keys: 0, upserts: 0, deletes: 0, rounds: 0 };
  for (let i = 0; i < keys.length; i += per) {
    const batch = keys.slice(i, i + per);
    const blockers = applyBlockers(summarise(batch.length, await planFixCommitsFor(dbs, batch)));
    if (blockers.length > 0)
      throw new Error(
        `apply stopped before keys ${batch[0]}..${batch[batch.length - 1]}: ${blockers.join('; ')}`,
      );
    const r = await deriveFixCommitsFor(dbs, batch);
    total.keys += r.keys;
    total.upserts += r.upserts;
    total.deletes += r.deletes;
    total.rounds += r.rounds;
    opts.progress?.(Math.min(i + per, keys.length), keys.length, r);
  }
  return total;
}

/**
 * Per source: `fix_refs` rows, and those with no `fix_commits` row for the same vuln, repo (with or without `.git`) and
 * ref. A rough check to read before and after; some rows rightly derive nothing (a host with no commit page).
 */
export const MISSING_BY_SOURCE_SQL = `SELECT r.source, COUNT(*) AS refs,
  SUM(CASE WHEN NOT EXISTS (SELECT 1 FROM fix_commits c WHERE c.vuln_key = r.vuln_key AND c.ref = r.ref
    AND (c.repo = r.repo OR c.repo = r.repo || '.git' OR c.repo || '.git' = r.repo)) THEN 1 ELSE 0 END) AS no_commit
  FROM fix_refs r GROUP BY r.source ORDER BY r.source`;
