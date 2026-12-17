-- fix-reach: what the reachability job (apps/collector/src/fix-reach.ts) has spent in all, against the owner's
-- approval of about 8,000 GitHub requests (REACH_GITHUB_TOTAL_CAP). One row. The hourly cap and the per-host stops of
-- the GitHub guard (github_budget, github_host_stop) still apply to every request on top of this.
-- To pause the job: UPDATE fix_reach_spend SET paused = 1. Raising the cap needs the owner's approval.
CREATE TABLE fix_reach_spend (
  id TEXT PRIMARY KEY CHECK (id = 'total'),
  github INTEGER NOT NULL DEFAULT 0 CHECK (github >= 0),
  other INTEGER NOT NULL DEFAULT 0 CHECK (other >= 0),
  paused INTEGER NOT NULL DEFAULT 0 CHECK (paused IN (0, 1)),
  updated_at TEXT
) WITHOUT ROWID;
