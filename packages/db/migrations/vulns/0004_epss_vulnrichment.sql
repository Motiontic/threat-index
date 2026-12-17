-- epss-vulnrichment (SPEC.md). Additive: three EPSS tables and the CISA Vulnrichment table.
-- vulns.epss, epss_pct, epss_date and epss_model stay in place and unused: readers take EPSS from `epss`.

-- The current EPSS score per CVE. Written only when the shown value moves (see @ti/core/epss).
CREATE TABLE epss (
  key TEXT PRIMARY KEY,
  epss REAL NOT NULL,
  pct REAL NOT NULL,
  model TEXT NOT NULL,
  modified TEXT NOT NULL,     -- FIRST score_date of the file this value came from; newer wins
  fetched_at TEXT NOT NULL,
  job_id TEXT NOT NULL
) WITHOUT ROWID;

-- Change points: one row each time a CVE's shown EPSS value moved, on the day FIRST scored it.
CREATE TABLE epss_history (
  key TEXT NOT NULL,
  day TEXT NOT NULL,
  epss REAL NOT NULL,
  pct REAL NOT NULL,
  model TEXT NOT NULL,
  PRIMARY KEY (key, day)
) WITHOUT ROWID;

-- One row per loaded FIRST file: what upstream had and what was written, for freshness and completeness.
CREATE TABLE epss_days (
  day TEXT PRIMARY KEY,
  model TEXT NOT NULL,
  score_date TEXT NOT NULL,
  upstream_rows INTEGER NOT NULL,
  bad_rows INTEGER NOT NULL,
  written INTEGER NOT NULL,
  fetched_at TEXT NOT NULL,
  job_id TEXT NOT NULL
) WITHOUT ROWID;

-- CISA's ADP container (Vulnrichment) per CVE: SSVC decision points, KEV flag, CVSS, CWE.
CREATE TABLE vulnrichment (
  key TEXT PRIMARY KEY,
  exploitation TEXT,
  automatable TEXT,
  technical_impact TEXT,
  ssvc_version TEXT,
  ssvc_at TEXT,
  kev_added TEXT,
  cvss REAL,
  cvss_version TEXT,
  cvss_vector TEXT,
  cwe TEXT NOT NULL DEFAULT '[]',
  modified TEXT NOT NULL,     -- CISA-ADP providerMetadata.dateUpdated
  fetched_at TEXT NOT NULL
) WITHOUT ROWID;
