-- fix-sources-cve: where a fix row's evidence comes from. Rows written before this migration were all named by
-- OSV or GitHub Advisory records, so they take the default. The row's confidence is computed from its own origin's
-- evidence only (packages/core/src/fix-commits.ts), so a new origin never raises an existing row.
ALTER TABLE fix_commits ADD COLUMN origin TEXT NOT NULL DEFAULT 'advisory'
  CHECK (origin IN ('advisory', 'cna_git', 'patch_ref'));
CREATE INDEX fix_commits_by_origin ON fix_commits (origin, published);
-- The grade a buyer filters on (owner decision 2026-12-17): gold = cna_git commits and advisory high commits not
-- resting on an OSS-Fuzz bisection alone; silver = patch_ref commits; NULL otherwise. bisected = 1 when only OSS-Fuzz
-- records name the row and one does by a GIT range. Both are recomputed on every derive; no index (a grade filter
-- reads the published index, and gold is most rows).
ALTER TABLE fix_commits ADD COLUMN grade TEXT CHECK (grade IN ('gold', 'silver'));
ALTER TABLE fix_commits ADD COLUMN bisected INTEGER NOT NULL DEFAULT 0 CHECK (bisected IN (0, 1));
