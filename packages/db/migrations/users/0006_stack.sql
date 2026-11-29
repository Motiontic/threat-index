-- My Stack: the software a user runs. Separate from the watchlist. version '' means any version.
CREATE TABLE stack_items (
  user_id TEXT NOT NULL,
  tool_key TEXT NOT NULL,               -- product or package tool ID, at most 256 characters
  version TEXT NOT NULL DEFAULT '',     -- as the user wrote it (validVersionText), at most 64 characters
  id TEXT NOT NULL,                     -- random, opaque, 22 characters (newStackItemId); used in URLs
  created_at TEXT NOT NULL,
  alerts_on INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (user_id, tool_key, version)
) WITHOUT ROWID;
CREATE INDEX stack_items_by_tool ON stack_items (tool_key);
CREATE UNIQUE INDEX stack_items_by_id ON stack_items (user_id, id);

-- The in-app activity feed, written by notify when a change matches a stack item. Kept 90 days.
CREATE TABLE stack_events (
  user_id TEXT NOT NULL,
  change_id TEXT NOT NULL,              -- ti_signals changes.id
  tool_key TEXT NOT NULL,
  kind TEXT NOT NULL,                   -- changes.kind
  entity_key TEXT NOT NULL,             -- changes.entity_key
  at TEXT NOT NULL,                     -- changes.at
  version_check TEXT NOT NULL CHECK (version_check IN ('any','hit','unknown')),
  created_at TEXT NOT NULL,
  PRIMARY KEY (user_id, change_id, tool_key)
) WITHOUT ROWID;
CREATE INDEX stack_events_by_user ON stack_events (user_id, at);
CREATE INDEX stack_events_by_age ON stack_events (created_at);
