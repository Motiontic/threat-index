-- fix-sources-cve: where a fix row's evidence comes from. Rows written before this migration were all named by
-- OSV or GitHub Advisory records, so they take the default. The row's confidence is computed from its own origin's
-- evidence only (packages/core/src/fix-commits.ts), so a new origin never raises an existing row.
ALTER TABLE fix_commits ADD COLUMN origin TEXT NOT NULL DEFAULT 'advisory'
  CHECK (origin IN ('advisory', 'cna_git', 'patch_ref'));

-- The grade a buyer filters on (owner decisions 2026-12-17): gold = cna_git commits; silver = patch_ref commits and
-- advisory high commits not resting on an OSS-Fuzz bisection alone; NULL otherwise. bisected = 1 when only OSS-Fuzz
-- records name the row and one does by a GIT range. The loader recomputes both on every derive (gradeOf in
-- packages/core/src/fix-commits.ts). No index on origin or grade: the page query reads the published, first_seen or
-- primary-key index and filters, and every origin index entry would cost a write per derived row.
ALTER TABLE fix_commits ADD COLUMN grade TEXT CHECK (grade IN ('gold', 'silver'));
ALTER TABLE fix_commits ADD COLUMN bisected INTEGER NOT NULL DEFAULT 0 CHECK (bisected IN (0, 1));

-- The two guards an advisory row must pass before it can be gold (owner decision 2026-12-17, after advisory high
-- measured 56/59 = 94.9%). Guard (a), own_record: a record naming at most one CVE names the commit; it is read from
-- fix_refs.cves, which records stored before this migration lack (NULL), so their rows start at 0 until the record is
-- parsed again. Guard (b), reachable: the commit was found in the stored repo (1), not found (0), not checked (NULL).
-- Even with both, an advisory row stays silver until ADVISORY_GOLD_CLEARED (packages/core/src/fix-commits.ts) is set
-- by a reviewed PR citing a fresh blind sample whose 95% Wilson lower bound is at least 95%.
ALTER TABLE fix_refs ADD COLUMN cves INTEGER CHECK (cves >= 0);
ALTER TABLE fix_commits ADD COLUMN own_record INTEGER NOT NULL DEFAULT 0 CHECK (own_record IN (0, 1));
ALTER TABLE fix_commits ADD COLUMN reachable INTEGER CHECK (reachable IN (0, 1));

-- Rows stored before this migration (all advisory) get the values the loader would give them, so `grade=gold` does
-- not wait for each vulnerability to be re-derived. Same rule as bisectedOnly/gradeOf, read from `evidence` (which
-- names up to 20 records, strongest kind first).
UPDATE fix_commits SET bisected = 1
WHERE EXISTS (SELECT 1 FROM json_each(fix_commits.evidence) WHERE json_extract(value, '$.kind') = 'git_range')
  AND NOT EXISTS (
    SELECT 1 FROM json_each(fix_commits.evidence)
    WHERE json_extract(value, '$.source') <> 'osv'
       OR json_extract(value, '$.sourceId') NOT GLOB 'OSV-[0-9][0-9][0-9][0-9]-[0-9]*'
  );
UPDATE fix_commits SET grade = CASE
    WHEN sha IS NULL THEN NULL
    WHEN origin = 'cna_git' THEN 'gold'
    WHEN origin = 'patch_ref' THEN 'silver'
    WHEN confidence = 'high' AND bisected = 0 THEN 'silver'
    ELSE NULL
  END;

-- Only full 40-hex SHAs are stored now (defect 3): a stored short or truncated SHA row is never served, so it goes.
DELETE FROM fix_commits WHERE sha IS NOT NULL AND (length(sha) <> 40 OR sha GLOB '*[^0-9a-f]*');
