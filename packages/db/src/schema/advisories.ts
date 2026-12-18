import { sql } from 'drizzle-orm';
import { index, integer, primaryKey, real, sqliteTable, text } from 'drizzle-orm/sqlite-core';

/**
 * ti_advisories: every source record; doubles as the alias map (any ID -> vuln_key)
 * Mirrors migrations/advisories/0001_init.sql, 0002_package_data.sql, 0003_affected_by_name.sql,
 * 0004_package_malicious.sql, 0005_tools.sql, 0006_fix_commits.sql, 0007_fix_origin.sql, 0008_fix_reach.sql and 0009_cpe_products.sql. The SQL is the source of truth; every table there is
 * WITHOUT ROWID except tool_vulns (see ROWID_TABLES in table-info.ts), and CHECK constraints are not modelled. A Workers test compares these columns to
 * PRAGMA table_info.
 */
export const advisories = sqliteTable(
  'advisories',
  {
    source: text('source').notNull(),
    sourceId: text('source_id').notNull(),
    vulnKey: text('vuln_key'),
    status: text('status').notNull().default('active'),
    published: text('published'),
    modified: text('modified').notNull(),
    url: text('url'),
    licence: text('licence'),
  },
  (t) => [primaryKey({ columns: [t.source, t.sourceId] }), index('advisories_by_vuln').on(t.vulnKey)],
);

/** migrations/advisories/0002_package_data.sql: one row per source record that names affected packages. */
export const packageAdvisories = sqliteTable(
  'package_advisories',
  {
    source: text('source').notNull(),
    sourceId: text('source_id').notNull(),
    vulnKey: text('vuln_key').notNull(),
    status: text('status').notNull().default('active'),
    summary: text('summary'),
    severity: text('severity'),
    reviewed: integer('reviewed').notNull().default(0),
    url: text('url'),
    published: text('published'),
    modified: text('modified').notNull(),
    /** migrations/advisories/0004_package_malicious.sql */
    malicious: integer('malicious').notNull().default(0),
  },
  (t) => [primaryKey({ columns: [t.source, t.sourceId] }), index('package_advisories_by_vuln').on(t.vulnKey)],
);

/** migrations/advisories/0002_package_data.sql: one row per affected range (or exact-version list). */
export const affected = sqliteTable(
  'affected',
  {
    ecosystem: text('ecosystem').notNull(),
    name: text('name').notNull(),
    source: text('source').notNull(),
    sourceId: text('source_id').notNull(),
    rangeNo: integer('range_no').notNull(),
    vulnKey: text('vuln_key').notNull(),
    rangeType: text('range_type').notNull(),
    introduced: text('introduced').notNull().default('0'),
    fixed: text('fixed'),
    lastAffected: text('last_affected'),
    versions: text('versions'),
  },
  (t) => [
    primaryKey({ columns: [t.ecosystem, t.name, t.source, t.sourceId, t.rangeNo] }),
    index('affected_by_record').on(t.source, t.sourceId),
    index('affected_by_vuln').on(t.vulnKey),
    index('affected_by_name').on(t.name, t.ecosystem),
  ],
);

/** migrations/advisories/0005_tools.sql: one row per vendor product. Packages are read from `affected`. */
export const tools = sqliteTable(
  'tools',
  {
    key: text('key').primaryKey(),
    name: text('name').notNull(),
    vendor: text('vendor').notNull(),
    companyKey: text('company_key'),
    curated: integer('curated').notNull().default(0),
    mergedInto: text('merged_into'),
    modified: text('modified').notNull(),
  },
  (t) => [
    index('tools_by_company').on(t.companyKey).where(sql`${t.companyKey} IS NOT NULL`),
    index('tools_by_merge').on(t.mergedInto).where(sql`${t.mergedInto} IS NOT NULL`),
  ],
);

/** migrations/advisories/0005_tools.sql: spellings that resolve to a tool other than their own key. */
export const toolNames = sqliteTable(
  'tool_names',
  {
    nameKey: text('name_key').primaryKey(),
    toolKey: text('tool_key').notNull(),
    via: text('via').notNull(),
    modified: text('modified').notNull(),
  },
  (t) => [index('tool_names_by_tool').on(t.toolKey)],
);

/** migrations/advisories/0005_tools.sql: one row per (product, vulnerability, source kind). Not WITHOUT ROWID. */
export const toolVulns = sqliteTable(
  'tool_vulns',
  {
    toolKey: text('tool_key').notNull(),
    vulnKey: text('vuln_key').notNull(),
    via: text('via').notNull(),
    rank: integer('rank').notNull(),
    title: text('title'),
    published: text('published'),
    cvss: real('cvss'),
    versions: text('versions'),
    modified: text('modified').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.toolKey, t.vulnKey, t.via] }),
    index('tool_vulns_by_vuln').on(t.vulnKey),
    index('tool_vulns_by_rank').on(t.toolKey, t.rank, t.published),
  ],
);

/** migrations/advisories/0005_tools.sql: search terms for product tools. */
export const toolTerms = sqliteTable(
  'tool_terms',
  {
    term: text('term').notNull(),
    toolKey: text('tool_key').notNull(),
  },
  (t) => [primaryKey({ columns: [t.term, t.toolKey] })],
);

/** migrations/advisories/0006_fix_commits.sql: one row per (record, repo, commit or PR) a record names as a fix. */
export const fixRefs = sqliteTable(
  'fix_refs',
  {
    source: text('source').notNull(),
    sourceId: text('source_id').notNull(),
    repo: text('repo').notNull(),
    ref: text('ref').notNull(),
    vulnKey: text('vuln_key').notNull(),
    kind: text('kind').notNull(),
    ecosystem: text('ecosystem'),
    published: text('published'),
    recordModified: text('record_modified').notNull(),
    // 0007_fix_origin.sql (appended)
    cves: integer('cves'),
  },
  (t) => [
    primaryKey({ columns: [t.source, t.sourceId, t.repo, t.ref] }),
    index('fix_refs_by_vuln').on(t.vulnKey),
  ],
);

/** migrations/advisories/0006_fix_commits.sql: one row per (vuln, repo, commit or PR), derived by the loader. */
export const fixCommits = sqliteTable(
  'fix_commits',
  {
    vulnKey: text('vuln_key').notNull(),
    repo: text('repo').notNull(),
    ref: text('ref').notNull(),
    sha: text('sha'),
    pr: integer('pr'),
    url: text('url').notNull(),
    confidence: text('confidence').notNull(),
    evidence: text('evidence').notNull(),
    ecosystems: text('ecosystems').notNull(),
    published: text('published'),
    firstSeen: text('first_seen').notNull(),
    changedAt: text('changed_at').notNull(),
    // 0007_fix_origin.sql (ALTER TABLE ADD COLUMN appends, so these come last)
    origin: text('origin').notNull().default('advisory'),
    grade: text('grade'),
    bisected: integer('bisected').notNull().default(0),
    ownRecord: integer('own_record').notNull().default(0),
    reachable: integer('reachable'),
    // 0008_fix_reach.sql (appended): how guard (b) was checked, by apps/collector/src/fix-reach.ts
    reachStatus: text('reach_status'),
    reachMethod: text('reach_method'),
    reachCheckedAt: text('reach_checked_at'),
    reachAttempts: integer('reach_attempts').notNull().default(0),
  },
  (t) => [
    primaryKey({ columns: [t.vulnKey, t.repo, t.ref] }),
    index('fix_commits_by_published').on(t.published),
    index('fix_commits_by_seen').on(t.firstSeen),
    // Not declared here: 0008_fix_reach.sql's partial index fix_commits_reach_todo. It holds only advisory silver
    // commits not yet checked, so the meter (one unit per declared index on every write) would overcount it.
  ],
);

/** migrations/advisories/0009_cpe_products.sql: one row per vendor product in NVD's CPE dictionary. */
export const cpeProducts = sqliteTable('cpe_products', {
  key: text('key').primaryKey(),
  name: text('name').notNull(),
  vendor: text('vendor').notNull(),
  product: text('product').notNull(),
  renamedTo: text('renamed_to'),
  modified: text('modified').notNull(),
  fetchedAt: text('fetched_at').notNull(),
});
