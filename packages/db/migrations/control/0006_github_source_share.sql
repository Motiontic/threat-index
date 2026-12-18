-- Each source's share of the GitHub hourly cap (packages/core/src/github-budget.ts, GITHUB_SOURCE_HOURLY_SHARE).
-- On 18 Dec 2026 OpenSSF's backlog took all 4,000 requests of hour 00 and every other GitHub reader got none.
-- source_id is a registry id, or a job's own key ('fix-reach').
CREATE TABLE github_source_budget (
  hour TEXT NOT NULL,                   -- UTC hour, 'YYYY-MM-DDTHH', as github_budget.hour
  source_id TEXT NOT NULL,
  requests INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, source_id)
) WITHOUT ROWID;

-- Source file reads (contents API / raw) together get at most GITHUB_FILE_POOL (3,000) of the hour; the other 1,000
-- (head, compare, commit lists, fix-reach) can never be taken by them. requests - file_requests is that floor's use.
ALTER TABLE github_budget ADD COLUMN file_requests INTEGER NOT NULL DEFAULT 0;
