-- One row per vendor product. Packages are software too, but are read from `affected`.
CREATE TABLE tools (
  key TEXT PRIMARY KEY,                 -- product tool ID '<vendor>/<product>'
  name TEXT NOT NULL,                   -- display name, cleaned, at most 120 characters
  vendor TEXT NOT NULL,                 -- display vendor, cleaned, at most 120 characters
  company_key TEXT,                     -- ti_world companies.key, set only from the curated list
  curated INTEGER NOT NULL DEFAULT 0,   -- 1 when the curated list defines this tool
  merged_into TEXT,                     -- set when this key now belongs to another tool; pages redirect
  modified TEXT NOT NULL                -- time of writing
) WITHOUT ROWID;
CREATE INDEX tools_by_company ON tools (company_key) WHERE company_key IS NOT NULL;
CREATE INDEX tools_by_merge ON tools (merged_into) WHERE merged_into IS NOT NULL;

-- A spelling that resolves to a tool other than its own key, and every package that belongs to a product tool.
-- A name key with no row resolves as described in the spec (its own product key, or cpeProductKey).
CREATE TABLE tool_names (
  name_key TEXT PRIMARY KEY,            -- 'cna:…', 'adp:…', 'kev:…', 'csaf:…', 'cpe:…' or a package tool ID
  tool_key TEXT NOT NULL,
  via TEXT NOT NULL CHECK (via IN ('learned','curated')),
  modified TEXT NOT NULL                -- time of writing
) WITHOUT ROWID;
CREATE INDEX tool_names_by_tool ON tool_names (tool_key);

-- One row per (product, vulnerability, source kind). Written for every record, hot or cold, so a page shows full
-- history. A vulnerability named by several sources has several rows; readers group by vuln_key.
-- Not WITHOUT ROWID: `versions` can be several kilobytes.
CREATE TABLE tool_vulns (
  tool_key TEXT NOT NULL,
  vuln_key TEXT NOT NULL,               -- the hub key: CVE ID, or the source ID
  via TEXT NOT NULL CHECK (via IN ('cna','adp','cpe','kev','csaf')),
  rank INTEGER NOT NULL CHECK (rank BETWEEN 0 AND 3),   -- 0 fix_now, 1 fix_soon, 2 plan, 3 note
  title TEXT,                           -- cleaned, at most 160 characters (cold records have no vulns row)
  published TEXT,
  cvss REAL,
  versions TEXT,                        -- JSON ProductVersions (at most 50 statements), as this source wrote them
  modified TEXT NOT NULL,               -- time of writing
  PRIMARY KEY (tool_key, vuln_key, via)
);
CREATE INDEX tool_vulns_by_vuln ON tool_vulns (vuln_key);
CREATE INDEX tool_vulns_by_rank ON tool_vulns (tool_key, rank, published);

-- Search terms for product tools: toolTerms() of the display name, vendor and display spellings.
CREATE TABLE tool_terms (
  term TEXT NOT NULL,                   -- at most 64 characters
  tool_key TEXT NOT NULL,
  PRIMARY KEY (term, tool_key)
) WITHOUT ROWID;
