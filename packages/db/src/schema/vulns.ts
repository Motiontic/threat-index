import { integer, primaryKey, real, sqliteTable, text } from 'drizzle-orm/sqlite-core';

/**
 * ti_vulns: one row per hot flaw (CVE ID, or the source ID when there is no CVE)
 * Mirrors migrations/vulns/0001_init.sql. The SQL is the source of truth; every table there is
 * WITHOUT ROWID, and CHECK constraints are not modelled. A Workers test compares these columns to
 * PRAGMA table_info.
 */
export const vulns = sqliteTable('vulns', {
  key: text('key').primaryKey(),
  kind: text('kind').notNull(),
  title: text('title').notNull(),
  summary: text('summary'),
  published: text('published'),
  modified: text('modified').notNull(),
  cvss: real('cvss'),
  cvssVersion: text('cvss_version'),
  cvssSource: text('cvss_source'),
  cwe: text('cwe'),
  kevAdded: text('kev_added'),
  kevDue: text('kev_due'),
  ransomware: integer('ransomware').notNull().default(0),
  exploitPublic: integer('exploit_public').notNull().default(0),
  /** Unused since 0004: readers take EPSS from the `epss` table. */
  epss: real('epss'),
  epssPct: real('epss_pct'),
  epssDate: text('epss_date'),
  epssModel: text('epss_model'),
  aiRelated: integer('ai_related').notNull().default(0),
  hot: integer('hot').notNull().default(1),
  sources: text('sources'),
  docKey: text('doc_key'),
  cvssFrom: text('cvss_from'),
});

/** The current EPSS score per CVE (migrations/vulns/0004). Written only when the shown value moves. */
export const epss = sqliteTable('epss', {
  key: text('key').primaryKey(),
  epss: real('epss').notNull(),
  pct: real('pct').notNull(),
  model: text('model').notNull(),
  modified: text('modified').notNull(),
  fetchedAt: text('fetched_at').notNull(),
  jobId: text('job_id').notNull(),
});

/** EPSS change points: one row each time a CVE's shown value moved. */
export const epssHistory = sqliteTable(
  'epss_history',
  {
    key: text('key').notNull(),
    day: text('day').notNull(),
    epss: real('epss').notNull(),
    pct: real('pct').notNull(),
    model: text('model').notNull(),
  },
  (t) => [primaryKey({ columns: [t.key, t.day] })],
);

/** One row per loaded FIRST file. */
export const epssDays = sqliteTable('epss_days', {
  day: text('day').primaryKey(),
  model: text('model').notNull(),
  scoreDate: text('score_date').notNull(),
  upstreamRows: integer('upstream_rows').notNull(),
  badRows: integer('bad_rows').notNull(),
  written: integer('written').notNull(),
  fetchedAt: text('fetched_at').notNull(),
  jobId: text('job_id').notNull(),
});

/** CISA's ADP container (Vulnrichment) per CVE. */
export const vulnrichment = sqliteTable('vulnrichment', {
  key: text('key').primaryKey(),
  exploitation: text('exploitation'),
  automatable: text('automatable'),
  technicalImpact: text('technical_impact'),
  ssvcVersion: text('ssvc_version'),
  ssvcAt: text('ssvc_at'),
  kevAdded: text('kev_added'),
  cvss: real('cvss'),
  cvssVersion: text('cvss_version'),
  cvssVector: text('cvss_vector'),
  cwe: text('cwe').notNull().default('[]'),
  modified: text('modified').notNull(),
  fetchedAt: text('fetched_at').notNull(),
});
