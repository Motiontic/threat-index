-- Fix commits (SPEC fix-commits, part B).
-- One row per (record, repo, commit or PR) that a source record names as a fix. Owned by its record, like
-- `affected`: a changed record re-sends its rows and deletes the ones it no longer has.
CREATE TABLE fix_refs (
  source TEXT NOT NULL, source_id TEXT NOT NULL,
  repo TEXT NOT NULL,                   -- canonical https URL (parsers/src/fixes.ts normaliseRepo)
  ref TEXT NOT NULL,                    -- lower-case hex SHA, or 'pr:<n>'
  vuln_key TEXT NOT NULL,               -- the record's vuln key (CVE, else its own id), as in package_advisories
  kind TEXT NOT NULL CHECK (kind IN ('git_range','ref_fix','ref_web','ref_other','pr')),
  ecosystem TEXT,                       -- canonical ecosystem of the record's first affected package
  published TEXT,
  record_modified TEXT NOT NULL,        -- the record's `modified`; not named `modified` so rows upsert as sent
  PRIMARY KEY (source, source_id, repo, ref)
) WITHOUT ROWID;
CREATE INDEX fix_refs_by_vuln ON fix_refs (vuln_key);

-- One row per (vuln, repo, commit or PR). Derived from fix_refs by the loader only; never written from an inbox.
CREATE TABLE fix_commits (
  vuln_key TEXT NOT NULL, repo TEXT NOT NULL, ref TEXT NOT NULL,
  sha TEXT, pr INTEGER,                 -- exactly one is set
  url TEXT NOT NULL,                    -- built by MTI from repo + sha/pr
  confidence TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
  evidence TEXT NOT NULL,               -- JSON [{source, sourceId, kind}], at most 20, strongest first
  ecosystems TEXT NOT NULL,             -- JSON array of canonical ecosystems, sorted
  published TEXT,                       -- earliest `published` of the records naming it
  first_seen TEXT NOT NULL,             -- when MTI first stored this row; an upsert never changes it
  changed_at TEXT NOT NULL,             -- when the row's content last changed
  PRIMARY KEY (vuln_key, repo, ref),
  CHECK ((sha IS NULL) <> (pr IS NULL))
) WITHOUT ROWID;
CREATE INDEX fix_commits_by_published ON fix_commits (published);
CREATE INDEX fix_commits_by_seen ON fix_commits (first_seen);
