-- Rebuilds `changes` so its CHECK list also allows new_vuln (a new vulnerability that names a vendor product).
-- SQLite can't alter a CHECK. Every column, constraint and index stays as 0001, 0003 and 0004 define them.
CREATE TABLE changes_v5 (
  id TEXT PRIMARY KEY, entity_key TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('newly_exploited','public_exploit','epss_band','fix_released','cvss_change','breach_notice','new_advisory','new_vuln')),
  old TEXT, new TEXT, at TEXT NOT NULL, source TEXT,
  event_at TEXT,
  quiet TEXT CHECK (quiet IN ('old','first_load','held'))
) WITHOUT ROWID;
INSERT INTO changes_v5 (id, entity_key, kind, old, new, at, source, event_at, quiet)
  SELECT id, entity_key, kind, old, new, at, source, event_at, quiet FROM changes;
DROP TABLE changes;
ALTER TABLE changes_v5 RENAME TO changes;
CREATE INDEX changes_by_time ON changes (at);
CREATE INDEX changes_alerts ON changes (at, id) WHERE quiet IS NULL;
