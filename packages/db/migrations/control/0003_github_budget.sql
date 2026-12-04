-- GitHub request guard (packages/core/src/github-budget.ts). Every request MTI sends to a GitHub host is
-- reserved here first: at most 1,000 an hour, and none while a stop is active.
CREATE TABLE github_budget (
  hour TEXT PRIMARY KEY,                -- UTC 'YYYY-MM-DDTHH'
  requests INTEGER NOT NULL DEFAULT 0,
  rate_remaining INTEGER, rate_limit INTEGER  -- last X-RateLimit-* seen
) WITHOUT ROWID;

-- One row at most. A stop is only ever extended, never shortened; delete the row to clear a stuck stop.
CREATE TABLE github_stop (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  until TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL
) WITHOUT ROWID;
