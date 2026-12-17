-- fix-sources-cve: where a fix row's evidence comes from. Rows written before this migration were all named by
-- OSV or GitHub Advisory records, so they take the default. The row's confidence is computed from its own origin's
-- evidence only (packages/core/src/fix-commits.ts), so a new origin never raises an existing row.
ALTER TABLE fix_commits ADD COLUMN origin TEXT NOT NULL DEFAULT 'advisory'
  CHECK (origin IN ('advisory', 'cna_git', 'patch_ref'));
CREATE INDEX fix_commits_by_origin ON fix_commits (origin, published);
