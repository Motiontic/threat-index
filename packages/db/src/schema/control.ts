import { index, integer, primaryKey, sqliteTable, text } from 'drizzle-orm/sqlite-core';

/**
 * ti_control: sources, bookmarks, runs, E2B jobs, budget meter
 * Mirrors migrations/control/0001_init.sql. The SQL is the source of truth; every table there is
 * WITHOUT ROWID, and CHECK constraints are not modelled. A Workers test compares these columns to
 * PRAGMA table_info.
 */
export const sources = sqliteTable('sources', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  pattern: text('pattern').notNull(),
  cadence: text('cadence').notNull(),
  licence: text('licence').notNull(),
  ingest: integer('ingest').notNull().default(1),
  display: text('display').notNull().default('full'),
  credit: text('credit'),
  homepage: text('homepage'),
  updatedAt: text('updated_at').notNull(),
});

export const cursors = sqliteTable('cursors', {
  sourceId: text('source_id').primaryKey(),
  kind: text('kind').notNull(),
  value: text('value'),
  etag: text('etag'),
  updatedAt: text('updated_at').notNull(),
});

export const runs = sqliteTable(
  'runs',
  {
    id: text('id').primaryKey(),
    sourceId: text('source_id').notNull(),
    startedAt: text('started_at').notNull(),
    finishedAt: text('finished_at'),
    status: text('status').notNull(),
    found: integer('found').notNull().default(0),
    written: integer('written').notNull().default(0),
    bytes: integer('bytes').notNull().default(0),
    error: text('error'),
    alerts: integer('alerts').notNull().default(0),
  },
  (t) => [index('runs_by_source').on(t.sourceId, t.startedAt)],
);

export const jobs = sqliteTable('jobs', {
  id: text('id').primaryKey(),
  kind: text('kind').notNull(),
  sourceId: text('source_id'),
  status: text('status').notNull(),
  sandboxId: text('sandbox_id'),
  createdAt: text('created_at').notNull(),
  finishedAt: text('finished_at'),
  manifestKey: text('manifest_key'),
  error: text('error'),
});

export const budget = sqliteTable('budget', {
  day: text('day').primaryKey(),
  d1Writes: integer('d1_writes').notNull().default(0),
  queueOps: integer('queue_ops').notNull().default(0),
  r2ClassA: integer('r2_class_a').notNull().default(0),
  emailsSent: integer('emails_sent').notNull().default(0),
  /** 0008: the backfill jobs' share of d1Writes; NULL for days before it was counted (packages/core/src/budget.ts). */
  bulkWrites: integer('bulk_writes').default(0),
});

/** migrations/control/0003_github_budget.sql. Written only by packages/core/src/github-budget.ts. */
export const githubBudget = sqliteTable('github_budget', {
  hour: text('hour').primaryKey(),
  requests: integer('requests').notNull().default(0),
  rateRemaining: integer('rate_remaining'),
  rateLimit: integer('rate_limit'),
  /** 0006: the hour's source file reads (GITHUB_FILE_POOL); requests - fileRequests is the floor pool's use. */
  fileRequests: integer('file_requests').notNull().default(0),
});

/** 0003. No longer read or written since 0004 (stops are per host); kept so a revert still works. */
export const githubStop = sqliteTable('github_stop', {
  id: integer('id').primaryKey(),
  until: text('until').notNull(),
  reason: text('reason').notNull(),
  at: text('at').notNull(),
});

/** migrations/control/0004_github_host_stop.sql. Written only by packages/core/src/github-budget.ts. */
export const githubHostStop = sqliteTable('github_host_stop', {
  host: text('host').primaryKey(),
  until: text('until').notNull(),
  reason: text('reason').notNull(),
  at: text('at').notNull(),
});

/** migrations/control/0005_fix_reach_spend.sql. Written only by apps/collector/src/fix-reach.ts. */
export const fixReachSpend = sqliteTable('fix_reach_spend', {
  id: text('id').primaryKey(),
  github: integer('github').notNull().default(0),
  other: integer('other').notNull().default(0),
  paused: integer('paused').notNull().default(0),
  updatedAt: text('updated_at'),
});

/** migrations/control/0006_github_source_share.sql. Written only by packages/core/src/github-budget.ts. */
export const githubSourceBudget = sqliteTable(
  'github_source_budget',
  {
    hour: text('hour').notNull(),
    sourceId: text('source_id').notNull(),
    requests: integer('requests').notNull().default(0),
  },
  (t) => [primaryKey({ columns: [t.hour, t.sourceId] })],
);

/** migrations/control/0007_rate_budget.sql. Written only by packages/core/src/rate-budget.ts. */
export const rateBudget = sqliteTable(
  'rate_budget',
  {
    grp: text('grp').notNull(),
    windowStart: integer('window_start').notNull(),
    requests: integer('requests').notNull().default(0),
  },
  (t) => [primaryKey({ columns: [t.grp, t.windowStart] })],
);
