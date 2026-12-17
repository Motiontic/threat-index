-- fix-reach: guard (b) of advisory gold (docs/fix-commits.md). The collector's reachability job
-- (apps/collector/src/fix-reach.ts) sets fix_commits.reachable for advisory silver commits and records how and when.
-- reach_status says what was found; reachable follows from it (1, 0, or NULL when it could not be told):
--   default_branch  GitHub: the commit is in the history of the repo's default branch            -> reachable 1
--   exists          another host: the git server sent the commit when asked for it by SHA         -> reachable 1
--   off_default     GitHub: the commit exists but not on the default branch (another branch, a tag,
--                   a fork, or force-pushed away; one request cannot tell these apart)            -> reachable 0
--   missing         the host says the commit is not in the repo                                   -> reachable 0
--   repo_missing    GitHub: the repo itself is gone                                               -> reachable 0
--   unsupported     the host cannot be asked cheaply (no git protocol v2 with shallow and filter) -> reachable NULL
--   error           the check failed (timeout, 5xx, a refusing host); tried again after 7 days,
--                   at most 3 times in all (reach_attempts)                                       -> reachable NULL
-- None of this changes a grade: advisory rows stay silver until ADVISORY_GOLD_CLEARED is set by a reviewed PR.
ALTER TABLE fix_commits ADD COLUMN reach_status TEXT CHECK (reach_status IN
  ('default_branch', 'exists', 'off_default', 'missing', 'repo_missing', 'unsupported', 'error'));
ALTER TABLE fix_commits ADD COLUMN reach_method TEXT CHECK (reach_method IN ('github-compare', 'git-upload-pack'));
ALTER TABLE fix_commits ADD COLUMN reach_checked_at TEXT;
ALTER TABLE fix_commits ADD COLUMN reach_attempts INTEGER NOT NULL DEFAULT 0 CHECK (reach_attempts >= 0);

-- The job's to-do list: advisory silver commits not checked yet, or whose last check failed. A partial index, so only
-- those rows cost an index write; the job's query repeats this WHERE so SQLite can use it.
CREATE INDEX fix_commits_reach_todo ON fix_commits (repo, ref)
  WHERE origin = 'advisory' AND grade = 'silver' AND (reach_checked_at IS NULL OR reach_status = 'error');
