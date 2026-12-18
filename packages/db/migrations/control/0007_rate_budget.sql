-- A request budget shared by the sources that call one rate-limited service (packages/core/src/rate-budget.ts).
-- NVD allows 5 requests per 30 s without a key across its API; `nvd` and `cpe-dictionary` both call it.
CREATE TABLE rate_budget (
  grp TEXT NOT NULL,                    -- the group, `rateLimit.shared` in the registry ('nvd')
  window_start INTEGER NOT NULL,        -- start of the 30 s window, ms since the epoch
  requests INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (grp, window_start)
) WITHOUT ROWID;
