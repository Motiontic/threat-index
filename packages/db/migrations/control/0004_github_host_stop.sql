-- GitHub stops per host (packages/core/src/github-budget.ts). A 403/429 stops only the host that answered:
-- one 429 from raw.githubusercontent.com (per-IP limits) must not stop api.github.com.
-- A host's stop is only ever extended, never shortened; delete its row to clear a stuck stop.
-- host '*' stops every GitHub host (GitHub's remaining budget for the token ran low).
-- github_stop (0003) is no longer read or written; it stays so that reverting the code still works.
CREATE TABLE github_host_stop (
  host TEXT PRIMARY KEY,                -- lowercased hostname, e.g. 'raw.githubusercontent.com', or '*'
  until TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL
) WITHOUT ROWID;
