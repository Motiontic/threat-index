import { getTableConfig, type SQLiteTable } from 'drizzle-orm/sqlite-core';
import type { DatabaseName } from './databases';
import * as advisories from './schema/advisories';
import * as control from './schema/control';
import * as signals from './schema/signals';
import * as users from './schema/users';
import * as vulns from './schema/vulns';
import * as world from './schema/world';
import { databaseFor } from './tables';

/** What the writer does when a row's key already exists. See docs in the loader-budget SPEC. */
export type WriteRule = 'newer' | 'upsert' | 'keep-first-seen' | 'insert-ignore' | 'none';

/**
 * An extra condition on the upsert's `WHERE`, so a later write cannot replace a protected row. The SQL is fixed
 * text here, never built from row data. `excluded` is the incoming row.
 */
export interface WriteGuard {
  /** ANDed to the `newer` comparison. */
  and: string;
}

export interface ColumnInfo {
  type: 'text' | 'integer' | 'real';
  notNull: boolean;
  hasDefault: boolean;
}

export interface TableInfo {
  name: string;
  db: DatabaseName;
  columns: ReadonlyMap<string, ColumnInfo>;
  primaryKey: readonly string[];
  secondaryIndexes: number;
  /**
   * 1 for a rowid table whose primary key is not a single INTEGER column: SQLite keeps a separate automatic
   * index for the key, so one insert writes one more b-tree. 0 for WITHOUT ROWID tables.
   */
  keyIndex: 0 | 1;
  guard?: WriteGuard;
  rule: WriteRule;
  versionColumn?: 'modified' | 'updated_at';
  /**
   * 0/1 flag columns that a copy with the same version may raise from 0 to 1 (never lower). A flag
   * derived by a newer parser can then reach rows already stored, without a newer `modified`.
   */
  raiseOnTie?: readonly string[];
}

/** Rules for tables that have no `modified` or `updated_at` column to compare. */
const OTHER_RULES: Record<string, WriteRule> = {
  runs: 'upsert',
  jobs: 'upsert',
  techniques: 'upsert',
  vuln_techniques: 'upsert',
  companies: 'upsert',
  signals: 'keep-first-seen',
  changes: 'insert-ignore',
  affected: 'upsert',
  fix_refs: 'upsert',
  fix_commits: 'keep-first-seen',
  tool_terms: 'insert-ignore',
  epss_history: 'upsert',
  epss_days: 'upsert',
  budget: 'none',
};

/**
 * Tables that are NOT `WITHOUT ROWID` (every other table is). `schema.test.ts` checks this set against the
 * migrations. A rowid table keyed by a single INTEGER column has no extra index; any other key has one.
 */
export const ROWID_TABLES: ReadonlySet<string> = new Set(['tool_vulns', 'watch_events']);

/** Curated rows survive later writes: a learned write never replaces a curated row (`newer` plus this guard). */
const GUARDS: Record<string, WriteGuard> = {
  tools: { and: 'AND (tools.curated = 0 OR excluded.curated = 1)' },
  tool_names: { and: "AND (tool_names.via <> 'curated' OR excluded.via = 'curated')" },
};

/** Per table: the flag columns a same-version copy may raise (see `TableInfo.raiseOnTie`). */
const RAISE_ON_TIE: Record<string, readonly string[]> = {
  package_advisories: ['malicious'],
};

/**
 * Only budget.ts writes the meter, only github-budget.ts writes the GitHub guard tables, only rate-budget.ts
 * writes rate_budget, and only the API writes accounts.
 */
const NEVER_WRITTEN = new Set([
  'budget',
  'github_budget',
  'github_stop',
  'github_host_stop',
  'github_source_budget',
  'rate_budget',
  'fix_reach_spend',
]);

const SCHEMAS: [DatabaseName, Record<string, unknown>][] = [
  ['ti_control', control],
  ['ti_vulns', vulns],
  ['ti_advisories', advisories],
  ['ti_signals', signals],
  ['ti_world', world],
  ['ti_users', users],
];

function build(): Map<string, TableInfo> {
  const map = new Map<string, TableInfo>();
  for (const [db, mod] of SCHEMAS) {
    for (const t of Object.values(mod)) {
      const cfg = getTableConfig(t as SQLiteTable);
      const columns = new Map<string, ColumnInfo>();
      const pk = new Set<string>();
      for (const c of cfg.columns) {
        const type = c.getSQLType();
        if (type !== 'text' && type !== 'integer' && type !== 'real')
          throw new Error(`${cfg.name}.${c.name}: unsupported column type ${type}`);
        columns.set(c.name, { type, notNull: c.notNull, hasDefault: c.hasDefault });
        if (c.primary) pk.add(c.name);
      }
      for (const k of cfg.primaryKeys) for (const c of k.columns) pk.add(c.name);
      const versionColumn = columns.has('modified')
        ? 'modified'
        : columns.has('updated_at')
          ? 'updated_at'
          : undefined;
      let rule: WriteRule;
      if (db === 'ti_users' || NEVER_WRITTEN.has(cfg.name)) rule = 'none';
      else if (versionColumn) rule = 'newer';
      else rule = OTHER_RULES[cfg.name] ?? 'none';
      if (map.has(cfg.name)) throw new Error(`table ${cfg.name} is defined twice`);
      const info: TableInfo = {
        name: cfg.name,
        db,
        columns,
        primaryKey: [...pk],
        secondaryIndexes: cfg.indexes.length,
        keyIndex:
          ROWID_TABLES.has(cfg.name) &&
          !(pk.size === 1 && columns.get([...pk][0] as string)?.type === 'integer')
            ? 1
            : 0,
        rule,
        ...(rule === 'newer' && versionColumn ? { versionColumn } : {}),
      };
      const raise = (RAISE_ON_TIE[cfg.name] ?? []).filter((c) => columns.get(c)?.type === 'integer');
      if (rule === 'newer' && raise.length > 0) info.raiseOnTie = raise;
      const guard = GUARDS[cfg.name];
      if (guard) {
        if (rule !== 'newer') throw new Error(`${cfg.name}: a guard needs the newer rule`);
        info.guard = guard;
      }
      if (databaseFor(cfg.name) !== db) throw new Error(`${cfg.name}: database mismatch`);
      map.set(cfg.name, info);
    }
  }
  return map;
}

export const TABLES: ReadonlyMap<string, TableInfo> = build();

/** Every writable table, in the order a call's statements are issued. */
export const WRITE_ORDER: readonly string[] = [
  'sources',
  'cursors',
  'runs',
  'jobs',
  'techniques',
  'companies',
  'vuln_techniques',
  'breach_events',
  'breach_notices',
  'incidents',
  'signals',
  'changes',
  'vulns',
  'epss',
  'epss_history',
  'vulnrichment',
  // Last of the EPSS tables: the day row says the day's scores are in.
  'epss_days',
  'advisories',
  'package_advisories',
  'affected',
  'fix_refs',
  'fix_commits',
  'tools',
  'tool_names',
  'tool_vulns',
  'tool_terms',
  'cpe_products',
];

/** The order a call's databases are written in. */
export const DB_WRITE_ORDER: readonly DatabaseName[] = [
  'ti_control',
  'ti_world',
  'ti_signals',
  'ti_vulns',
  'ti_advisories',
];
