# tools-seams: shared contracts for the software registry and My Stack

## Why

MTI gets two connected features:

- **A software registry.** One page per piece of software: a vendor product (Jenkins, Langflow, Apache Log4j)
  or a package (npm `lodash`, PyPI `langflow`). Each page lists the known vulnerabilities, exploitation signals,
  malicious versions and vendor breaches for that software, and the registry is searchable by name.
- **My Stack.** A signed-in user keeps a list of the software they run, optionally with the version. When
  something happens to an item (a new vulnerability, exploitation, a public exploit, a fix, a malicious
  version, a breach at the vendor), they get an email, an entry in an in-app activity feed, and the same
  activity through MCP. My Stack is a new list. The existing watchlist (entries and packages) is unchanged.

Four changes are built next, on separate branches at the same time: the product data, the registry pages and
API, My Stack with its alerts, and the MCP tools. They meet at a few shared places: migrations, record types,
the ID and normalisation rules, API contracts, the API and MCP route lists, the web data layer and navigation,
the change kinds and an on/off switch. This change puts every meeting point on `main` once, as a migration, a
type, a pure helper or a stub, so the four later changes touch only their own files.

It adds no production-visible behaviour. With the switch off (production) every new route answers 404 and
nothing new is shown. With it on (staging) the routes answer 501, the navigation shows two new links, and the
pages show "Coming soon". Every new MCP tool is a disabled stub.

## Current state (checked on main 4981685)

| Area | Today |
| ---- | ----- |
| Product names | Dropped by every parser. `cve-json5.ts` keeps a `cna.affected` entry only for registry packages (`packageEntries`, lines 273-324; comment at 230). `nvd.ts` lists `configurations` as known but never maps it (lines 33-45). `kev.ts` reads `vendorProject` and `product` (lines 6-18) and emits only signals. `csaf.ts` `affectedOf` (lines 184-205) emits vendor products as `Affected` rows with no `rangeType`, which the linker skips (`affected.ts:118-121`) |
| Record types | `packages/core/src/types.ts`: `VulnRecord` (5-18), `Affected` (22-36), `AdvisoryRecord` (38-53), `SignalRecord` (58-66). No product field |
| D1 | No vendor, product or CPE column anywhere. ti_advisories has `advisories`, `package_advisories`, `affected`. `packages/db/src/tables.test.ts:29` and `test/db-tables.test.ts:22` expect 31 tables; `WRITE_ORDER` (`table-info.ts`, 16 entries) ends `…, changes, vulns, advisories, package_advisories, affected`; `OTHER_RULES` (lines 36-46) gives rules to tables with no `modified` |
| Schema test | `packages/linker/src/schema.test.ts:50-95` `parseTables` reads every `CREATE TABLE`, then every `RENAME`, then every `ADD COLUMN`. A second rebuild of `changes` through a `changes_new` table makes it throw "RENAME of unknown table" |
| Inbox | `apps/loader/src/inbox-tables.ts` lists the 12 tables a sandbox chunk may write |
| Change kinds | `ChangeKind` in `packages/linker/src/detect.ts:32-39`, `CHANGE_KINDS` in `tables.ts:113-121`, the `CHECK` list in `migrations/signals/0003_change_kinds.sql`; `event_at` and `quiet` added in `0004`. Wording in `apps/notify/src/render.ts` `describeChange` (108-127) and `shortChange` (129-146); labels in `apps/web/app/routes/home.tsx:52-60`; the home feed reads every kind (`apps/api/src/lib/home.ts:158`). Every notify matcher keeps only kinds in the user's triggers (`match.ts:113, 275, 358`), and no route edits triggers |
| Users DB | Last migration `users/0005_watch_events.sql`. `deleteUserData` (`apps/api/src/lib/delete-user.ts:15-42`) deletes 8 per-user tables; its test list is `apps/api/test/account.workers.test.ts:388-394`; the privacy page cites its lines (`apps/web/app/lib/privacy-content.ts:136, 152, 261`) |
| API routes | Mounted in `apps/api/src/index.ts:62-85`. MCP allow-list `MCP_ROUTES` in `apps/api/src/lib/mcp-routes.ts:26-50`. Watch routes refuse MCP `alertsOn: false` (`watch.ts:64`, `watch-packages.ts:67`); MCP removals are capped at 20 a day across all lists (`lib/watch-events.ts:42`) |
| Version rules | `inRange`, `comparerFor` in `@ti/core/versions`. `rowCovers`, `VersionRules`, `DEFAULT_RULES` and `baseEcosystem` live in `apps/api/src/lib/packages-match.ts:9-49`; its test imports them from there. Files in `versions/` may import only `./` or `../packages` (`no-regex.test.ts:36-40`) |
| Purls | `parsePurl` (`packages.ts:136-186`) requires a version. Maven names normalise to `group:artifact` |
| Web data layer | Only `apps/web/app/data/api.server.ts` may call `fetch` (`test/style.test.ts:51-56`). `getData` in `data.server.ts:49-72`; interfaces in `types.ts`; guards in `guards.ts` and `world-guards.ts`; fixture fakes in `fixture-api.server.ts` and `fixture-account.server.ts`. Routes in `app/routes.ts`. Navigation `MAIN_LINKS` in `components/shell.tsx:37-51`. `test/wrangler.test.ts:43, 57` pin the `vars` lists |
| MCP | `TOOL_ORDER` (13 names) and `TOOLS` in `apps/mcp/src/tools/index.ts:17-49`; `enabledTools()` filters on `enabled`. Callers: `INSTRUCTIONS` (a module constant, `instructions.ts:51`), `toolsHash` (`tools-hash.ts:9`), `server.ts:45`, and tests (`definitions.workers.test.ts:86, 158`, `tools.workers.test.ts:72`, `watch.workers.test.ts:69, 83`). `TOOL_LINES` (`instructions.ts:4-20`) is keyed by every `ToolName`; `skills.workers.test.ts:156` snapshots `instructionsFor(TOOL_ORDER)`. Stubs must equal `{name, enabled: false}` (`mcp.workers.test.ts:182`). `mtiLink` parts match `PART` with no `%` (`links.ts:4`) and are encoded again (line 14). The web docs test builds its tool list from the `enabled: true` text in tool files (`apps/web/test/docs-mcp.test.tsx:26-30`) |
| Feature switches | `MCP_ENABLED` exists for `/mcp`. No switch for anything else |

## What to build

### 1. Words used in this change

- **Software** (in code, *tool*): a vendor product or a package. Its ID is a **tool ID**, at most 256 characters.
- **Product tool ID:** `<vendor>/<product>`, two slugs (section 3). Example `apache/log4j`.
- **Package tool ID:** `pkg:<type>/<name>`. It looks like a package URL but is not one: `<name>` is the
  `normaliseName` output encoded as ONE segment with `encodeURIComponent`, and there is never a version,
  qualifier or subpath. `<type>` comes from this table:

  | Ecosystem | type | Ecosystem | type |
  | --- | --- | --- | --- |
  | npm | `npm` | Packagist | `composer` |
  | PyPI | `pypi` | Hex | `hex` |
  | Go | `golang` | Pub | `pub` |
  | Maven | `maven` | SwiftURL | `swift` |
  | crates.io | `cargo` | GitHub Actions | `github` |
  | RubyGems | `gem` | Debian | `debian` |
  | NuGet | `nuget` | Ubuntu | `ubuntu` |
  | Alpine | `alpine` | Red Hat | `redhat` |

  Examples: `pkg:npm/lodash`, `pkg:npm/%40babel%2Fcore`, `pkg:pypi/langflow`,
  `pkg:maven/org.apache.logging.log4j%3Alog4j-core`, `pkg:golang/github.com%2Fgin-gonic%2Fgin`,
  `pkg:debian/openssl`. OS package IDs carry no release, so they cover every release (as package watches do).
  Packages have no `tools` row: their data stays in `affected` and `package_advisories`.
- **Name key:** one spelling of a product by one source: `cna:<productKey>`, `adp:<productKey>`,
  `kev:<productKey>`, `csaf:<productKey>`, or `cpe:<part>:<vendor>:<product>` for a CPE 2.3 name (lower case,
  version and later fields dropped).
- **Resolving a name key:** if `tool_names` has a row for it, the tool is that row's `tool_key`. Otherwise a
  `cna:`/`adp:`/`kev:`/`csaf:` key resolves to the product key after its prefix, and a `cpe:` key resolves to
  `cpeProductKey`. A tool whose row has `merged_into` set resolves on to that key (one hop only).

### 2. Migrations (new files only; never edit an applied one)

`packages/db/migrations/advisories/0005_tools.sql`:

```sql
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
```

`packages/db/migrations/signals/0005_new_vuln.sql` rebuilds `changes` so its `CHECK` list also allows
`new_vuln` (a new vulnerability that names a vendor product). The temporary table is `changes_v5`. Every column,
constraint and index stays exactly as `0001`, `0003` and `0004` define them:

```sql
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
```

Rewrite `parseTables` in `packages/linker/src/schema.test.ts` to apply `CREATE TABLE`, `DROP TABLE`,
`ALTER TABLE … RENAME TO` and `ALTER TABLE … ADD COLUMN` statements in one pass, in file order across the
sorted migration files, so the existing `0003`/`0004` history and the new `0005` rebuild both parse to the
final table.

`packages/db/migrations/users/0006_stack.sql`:

```sql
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
```

With the migrations:

- **Drizzle mirrors** in `packages/db/src/schema/advisories.ts`, `signals.ts` and `users.ts`, with header
  comments listing the new files. Declare every index, because write cost is 1 + indexes; add the missing
  `changes_alerts` to `signals.ts` too.
- **Table counts:** `tables.test.ts` and `test/db-tables.test.ts` expect 37 tables.
- **Write order and rules:** append `tools`, `tool_names`, `tool_vulns`, `tool_terms` to `WRITE_ORDER` after
  `affected`. `tools`, `tool_names` and `tool_vulns` get `newer` on `modified` automatically; add
  `tool_terms: 'insert-ignore'` to `OTHER_RULES`. Writers set `modified` to the time of writing, so a later write
  of the same row wins.
- **Inbox:** `INBOX_TABLES` gains the four advisories tables, with the comment updated (written by the linker and
  by a backfill job). The stack tables are never in `INBOX_TABLES`.
- **Change kinds:** `ChangeKind` and `CHANGE_KINDS` gain `new_vuln`; `schema.test.ts` keeps matching the
  migration; `schema.workers.test.ts` covers every new table and index.

### 3. `packages/core/src/tools.ts` (pure, no I/O)

Types, added to `types.ts` and re-exported:

```ts
/** A vendor product named by a source record. Text as the source wrote it, cleaned and cut. */
export interface ProductRef {
  vendor: string;                 // at most 120 characters
  product: string;                // at most 120 characters
  via: 'cna' | 'adp' | 'cpe' | 'kev' | 'csaf';
  cpe?: string;                   // the first five CPE 2.3 fields only: 'cpe:2.3:<part>:<vendor>:<product>'
  versions?: ProductVersions;
}
export interface ProductVersions {
  defaultStatus?: 'affected' | 'unaffected' | 'unknown';
  statements: ProductVersion[];   // at most 50
}
export interface ProductVersion {
  status: 'affected' | 'unaffected' | 'unknown';
  version?: string;               // an exact version, or the lower bound when an upper bound is set; ≤ 64 chars
  lowerExcluded?: boolean;        // `version` is an excluded lower bound (NVD versionStartExcluding)
  lessThan?: string;              // ≤ 64 chars; '*' means no upper bound
  lessThanOrEqual?: string;       // ≤ 64 chars
  versionType?: string;           // as the source wrote it: semver, custom, rpm, maven, ...
  hasChanges?: boolean;           // the source lists status changes inside this range
}
```

`VulnRecord`, `AdvisoryRecord` and `SignalRecord` each gain an optional `products?: ProductRef[]` (at most
`MAX_PRODUCTS_PER_RECORD = 50`). No parser fills it in this change.

Helpers, each with unit tests:

- **`slugPart(raw: string): string | null`.**
  1. NFKD, strip diacritics, lower case.
  2. `&` becomes ` and `, `+` becomes ` plus ` (with spaces).
  3. Every run of characters outside `[a-z0-9.]` becomes `-`.
  4. Trim `-` and `.` from both ends, cut to 64 characters, trim again. Empty gives null.
- **`productKey(vendor: string, product: string): string | null`.** In this order:
  1. Clean each part: NFKD, strip diacritics, lower case, collapse whitespace, trim.
  2. Null when either cleaned part is in `JUNK_NAMES`: `n/a`, `na`, `n-a`, `unknown`, `unspecified`, `none`,
     `-`, `*`, `various`, `multiple`, `all`, `generic`, `other`.
  3. Vendor: strip these trailing words (whole words, longest first, repeatedly, ignoring a trailing `.` or `,`,
     and compared with dots removed, so `S.A.` matches `sa`) unless nothing would be left: `software foundation`, `foundation`, `incorporated`, `inc`, `llc`, `ltd`,
     `limited`, `corporation`, `corp`, `co`, `company`, `gmbh`, `ag`, `se`, `sa`, `s a`, `bv`, `b v`, `plc`,
     `oy`, `ab`, `srl`, `pty`. Do not strip other words (`software`, `systems`, `technologies`): learned and
     curated spellings merge those.
  4. `slugPart` each part. Null if either is null or now in `JUNK_NAMES`.
  5. Product: when the product slug starts with the vendor slug plus `-`, drop that prefix, unless nothing would
     be left; then trim `-` and `.` from both ends again, and give null if the result is empty or in
     `JUNK_NAMES`. Every non-null result must pass `parseToolId`.
  6. A vendor slug `pkg` becomes `pkg-`, so a product ID never starts `pkg:` or `pkg/`.
  7. Join with `/`.

  Tests include: (`Apache Software Foundation`, `Apache Log4j2`) → `apache/log4j2`; (`apache`, `log4j`) →
  `apache/log4j`; (`n/a`, `n/a`) → null; (`Microsoft Corporation`, `Internet Explorer`) →
  `microsoft/internet-explorer`; (`n8n`, `n8n`) → `n8n/n8n`; (`Notepad++`, `Notepad++`) →
  `notepad-plus-plus/notepad-plus-plus`; (`AT&T`, `Router`) → `at-and-t/router`; (`AG`, `Thing`) → `ag/thing`;
  (`pkg`, `x`) → `pkg-/x`.
- **`cpeNameKey(cpe: string): string | null`.** Accepts a CPE 2.3 formatted string with five or more fields;
  unescapes `\` escapes; returns `cpe:<part>:<vendor>:<product>` in lower case. Null for a `*` or `-` vendor or
  product, or a part other than `a`, `o` or `h`. **`cpeProductKey(cpe)`** gives `productKey(vendor, product)`
  with `_` read as a space.
- **`nameKey(via, vendor, product): string | null`** gives `<via>:<productKey>` for `cna`, `adp`, `kev` and
  `csaf`. **`parseNameKey(key)`** gives `{ via, productKey } | { via: 'cpe', cpe } | null` and round-trips.
- **`packageToolId(ecosystem: Ecosystem, name: string): string`** and **`parseToolId(id: string)`**, giving
  `{ kind: 'product'; key; vendor; product } | { kind: 'package'; ecosystem: Ecosystem; name } | null`.
  - A product ID is two parts, each matching the `slugPart` output form (or the vendor `pkg-`).
  - A package ID uses the type table in section 1; the name is decoded once and passed through `normaliseName`.
  - `parseToolId` refuses any ID longer than 256 characters, and any ID not equal to the ID rebuilt from its
    parse (so there is one spelling per tool). Round-trip tests for every ecosystem.
- **`toolPagePath(id)`** and **`toolApiPath(id)`**, the only builders of these paths (web, MCP and notify use
  them): product → `/tools/p/<vendor>/<product>` and `/v1/tools/p/<vendor>/<product>`; package →
  `/tools/pkg/<type>/<encoded name>` and `/v1/tools/pkg/<type>/<encoded name>`, the name staying one encoded
  segment. Both return null for an ID `parseToolId` refuses.
- **`toolTerms(name: string, vendor: string, spellings: string[]): string[]`.** `searchTerms` of display text
  only (never of name keys or IDs), deduplicated, at most 32 terms, each at most 64 characters.
- **`rankOf(p: Priority): 0 | 1 | 2 | 3`** and **`priorityOf(rank)`**.
- **`checkProductVersion(version: string, v: ProductVersions): 'hit' | 'clear' | 'unknown'`.**
  - A statement **covers** a version when:
    - it has `version` and no upper bound, and the version equals `version` exactly; or
    - the version is at or above the lower bound (strictly above with `lowerExcluded`) and below `lessThan` (or
      at or below `lessThanOrEqual`).
    - A lower bound of `0`, `*`, `unspecified`, `n/a` or an empty string means "from the start"; `lessThan: '*'`
      means no upper bound.
  - A statement **can be compared** when it has no `hasChanges`, and either it is an exact match or every bound
    it uses compares under the chosen comparer. A statement with no upper bound whose `version` is missing or
    is a "from the start" value (`0`, `*`, `unspecified`, `n/a`, empty) is NOT an exact match and can't be
    compared: it means "affected, versions not given", so on its own it gives `unknown`, never `clear`.
  - Comparer: `comparerFor` from `@ti/core/versions`, picked by `versionType` (case-insensitive): `semver` or
    `npm` → `npm`, `maven` → `Maven`, `python` or `pypi` → `PyPI`, `rpm` → `Red Hat`, `deb` or `dpkg` → `Debian`.
    Any other type compares only when both strings are dotted numbers (`^\d+(\.\d+){0,5}$`), part by part.
  - Result:
    - **`hit`** when an `affected` statement covers the version, or `defaultStatus` is `affected` and no
      comparable `unaffected` statement covers it.
    - **`clear`** only when every `affected` statement can be compared and none covers the version,
      `defaultStatus` is not `affected`, AND there is evidence about this version: at least one comparable
      `affected` statement, or a comparable `unaffected` statement that covers the version. A list that holds
      only `unaffected` or `unknown` statements, none covering the version, gives `unknown`.
    - **`unknown`** otherwise.
  - Tests cover each branch: default affected with an unaffected range; a `custom` type with dotted numbers; a
    `custom` type with text versions; `lessThan: '*'`; an excluded lower bound; `hasChanges`; an affected
    statement that can't be compared next to one that can.
- **`newStackItemId()`**: 16 random bytes from `crypto.getRandomValues`, base64url without padding
  (22 characters). **`isStackItemId(s)`**: `^[A-Za-z0-9_-]{22}$`. The ID carries nothing about the tool or
  version; the API finds the row by `(user_id, id)`.
- **Limits:** `MAX_TOOL_ID = 256`, `MAX_STACK_ITEMS = 200`, `MAX_TOOL_SEARCH_RESULTS = 20`,
  `MAX_TOOL_THREATS_PAGE = 50`, `STACK_EVENT_DAYS = 90`.

**Version helpers.** Move `rowCovers`, `VersionRules` and `DEFAULT_RULES` from
`apps/api/src/lib/packages-match.ts` to `packages/core/src/versions/covers.ts`, and `baseEcosystem` to
`packages/core/src/packages.ts`, so they keep to the `versions/` import rule. Export them from
`@ti/core/versions` and `@ti/core/packages`. `packages-match.ts` imports and re-exports all four, so its code and
tests pass untouched.

### 4. Change kinds in `@ti/core`

Move the `ChangeKind` union and `CHANGE_KINDS` into `packages/core/src/changes.ts`; the linker re-exports them
from `detect.ts` and `tables.ts`, so its imports are unchanged.

The `new_vuln` row, written later by the linker (not in this change):

| Column | Value |
| --- | --- |
| `id` | `new_vuln:<vuln_key>` (one row per vulnerability, insert-ignore) |
| `entity_key` | the vuln key |
| `old` | null |
| `new` | `<source>:<source_id>` of the first record that named a product |
| `event_at` | the record's `published` |
| `source` | that record's source |

It is built only for a record with products, published within 14 days of the link time, never by a first load or
backfill. Readers find its tools through `tool_vulns_by_vuln`. It is separate from `new_advisory`, which keeps
its meaning (a new package advisory) and its package-watch matching.

In this change:

- `render.ts` `describeChange` and `shortChange` gain fixed wording for `new_vuln` ("New vulnerability").
- `home.tsx` `CHANGE_LABELS` gains `new_vuln: 'New vulnerability'`.
- The home feed query (`apps/api/src/lib/home.ts:158`) leaves out `new_vuln`, which would flood it.
- A notify test shows that a `new_vuln` change for a watched entry, a watched package's vulnerability and a
  saved-search match queues nothing (no user's triggers contain `new_vuln`).

### 5. The curated list: `packages/core/src/tools-curated.ts`

```ts
export interface CuratedTool {
  key: string;            // product tool ID
  name: string;           // display name, at most 120 characters
  vendor: string;         // display vendor, at most 120 characters
  spellings: string[];    // name keys merged into this tool, at most 50
  packages: string[];     // package tool IDs that belong to it, at most 50
  companyKey?: string;    // ti_world companies.key, for breaches at the vendor
}
export const CURATED_TOOLS: readonly CuratedTool[];
```

Ship it with one entry, Apache Log4j (`apache/log4j`): spellings `cpe:a:apache:log4j`, `cna:apache/log4j2` and
`kev:apache/log4j2`; package `pkg:maven/org.apache.logging.log4j%3Alog4j-core`; no `companyKey`.

A unit test checks every entry: the key and every package ID parse with `parseToolId`; every spelling parses
with `parseNameKey`; no spelling or package appears in two entries; no entry's key is another entry's spelling;
text lengths hold.

Rule for the later data change, written into the file's header comment: learned spellings never overwrite a
`via = 'curated'` row or a `curated = 1` tool.

### 6. API contracts: `packages/core/src/tools-api.ts`

```ts
export type ToolKind = 'product' | 'package';
export interface ToolHit {
  id: string;                       // tool ID
  kind: ToolKind;
  name: string;
  vendor: string | null;            // null for packages
  ecosystem: string | null;         // canonical OSV name ('PyPI', 'crates.io'); null for products
  counts: Record<Priority, number>; // distinct vulnerabilities per priority
  latest: string | null;            // newest published date
}
export interface ToolSearchResponse { query: string; items: ToolHit[]; next: string | null; }
export interface ToolThreat {
  key: string;                      // vuln key
  title: string | null;
  priority: Priority;
  published: string | null;
  cvss: number | null;
  signals: MatchSignal[];           // from @ti/core/packages
  fixed: string[];                  // fixed versions, packages only; [] for products
  link: 'entry' | 'outside';        // 'entry' when MTI has a page for it
  url: string | null;               // the outside link when link = 'outside'
}
export interface ToolBreach { companyKey: string; name: string; notified: string | null; count: number | null; countUnit: string | null; }
export interface ToolResponse {
  tool: ToolHit & { spellings: string[]; packages: string[]; companyKey: string | null };
  threats: ToolThreat[];            // highest priority first, then newest
  next: string | null;
  breaches: ToolBreach[];           // at most 10, newest first; [] when no company is linked
  asOf: string;
}
export interface ToolVersionCheckResponse {
  tool: string;
  asked: string;
  result: 'hit' | 'clear' | 'unknown';
  hits: ToolThreat[];               // at most 50
  asOf: string;
}
export interface StackItem {
  id: string;                       // stack_items.id (opaque, random)
  tool: ToolHit;
  version: string | null;
  alertsOn: boolean;
  createdAt: string;
}
export interface StackListResponse { items: StackItem[]; limit: number; }
export interface StackActivityItem {
  id: string;                       // changes.id
  at: string;
  kind: ChangeKind;
  tool: { id: string; name: string };
  entity: { key: string; title: string | null; link: 'entry' | 'outside' | 'breach'; url: string | null };
  versionCheck: 'any' | 'hit' | 'unknown';
}
export interface StackActivityResponse { items: StackActivityItem[]; next: string | null; }
```

A merged tool answers with HTTP 301 to `toolApiPath` of the tool it merged into (web pages redirect the same way).

Request bodies, as strict zod schemas in the same file (bodies at most 4 KB, as `parseBody` already enforces):

- `VersionCheckBody`: `{ tool: string (≤256); version: string (≤64, validVersionText) }`.
- `StackAddBody`: `{ tool: string (≤256); version?: string (≤64, validVersionText); alertsOn?: boolean }`.
- `StackPatchBody`: `{ alertsOn: boolean }`.

Error codes the later changes must use (so web and MCP can be written against them now):

| Route | Status and code |
| --- | --- |
| any new route, switch off | 404 `not_found` (checked first) |
| stack routes, signed out | 401 `sign_in_required` (checked second) |
| bad body or query | 400 `bad_request` |
| `GET /v1/tools/...`, `POST /v1/tools/version-check`, `PUT /v1/me/stack/items` for a tool MTI has no records for | 404 `unknown_tool` |
| `PUT /v1/me/stack/items` with a full stack | 409 `limit_reached` |
| `PATCH` or `DELETE /v1/me/stack/items/:id` for an item the user doesn't have | 404 `not_found` |
| MCP `alertsOn: false` on `PUT` or `PATCH` | 403 `not_allowed_for_mcp` |
| MCP removals over the shared 20-a-day cap (stack removals count with watch removals) | 429 `removal_limit` |

### 7. ti-api: the switch, stub routes, MCP routes and deletion

- **`TOOLS_ENABLED`** var: `"1"` in `env.staging`, `"0"` at the top level (production). Add it to `Bindings`.
- **`apps/api/src/routes/tools.ts`**, mounted after `search`. Public, rate-limited like search:
  - `GET /v1/tools` (query `q`, `kind`, `cursor`);
  - `GET /v1/tools/p/:vendor/:product` (query `cursor`);
  - `GET /v1/tools/pkg/:type/:name` (name decoded once, as in `watch-packages.ts`; query `cursor`);
  - `POST /v1/tools/version-check` (body `VersionCheckBody`). A version is never sent in a URL: URLs are logged
    and GET answers can be cached.
- **`apps/api/src/routes/stack.ts`**, mounted after `watchPackages`, all behind `requireUser` and `noStore`:
  - `GET /v1/me/stack`;
  - `PUT /v1/me/stack/items` (body `StackAddBody`);
  - `PATCH /v1/me/stack/items/:id` (body `StackPatchBody`);
  - `DELETE /v1/me/stack/items/:id`;
  - `GET /v1/me/stack/activity` (query `cursor`).
- **Stub behaviour:** switch off → 404 `not_found`; then (stack routes) signed out → 401; then 501
  `not_implemented`.
- **`MCP_ROUTES`:** read scope for `GET /v1/tools`, `GET /v1/tools/p/:vendor/:product`,
  `GET /v1/tools/pkg/:type/:name`, `POST /v1/tools/version-check`, `GET /v1/me/stack`,
  `GET /v1/me/stack/activity`; watch scope for `PUT /v1/me/stack/items`, `PATCH /v1/me/stack/items/:id`,
  `DELETE /v1/me/stack/items/:id`.
- **`deleteUserData`** deletes `stack_items` and `stack_events` in the same batch; the account test's `TABLES`
  list gains both. Update the privacy page's line refs into `delete-user.ts`.
- **`watch_events`:** no migration (its `target` has no `CHECK`). Document in `lib/watch-events.ts` that stack
  changes made through MCP use the target `stack:<tool ID>` or `stack:<tool ID>@<version>`.

### 8. Other Workers

- **ti-notify:** add `TOOLS_ENABLED` (staging `"1"`, production `"0"`) to `wrangler.jsonc` and `env.ts`. Nothing
  reads it yet. Fix the stale "Nothing reads it yet" comment on `DB_ADVISORIES`.
- **ti-mcp:** add `TOOLS_ENABLED` the same way.
  - `TOOL_ORDER` gains, after `mti_watch_list`: `mti_search_software`, `mti_get_software`, `mti_stack_add`,
    `mti_stack_remove`, `mti_stack_list`, `mti_stack_activity`. Each is a `Stub` (`{name, enabled: false}`) in
    its own file under `tools/`. `TOOL_LINES` gains one fixed line each.
  - `ToolDef` gains an optional `feature?: 'tools'`. `enabledTools(env: { TOOLS_ENABLED?: string })` leaves out
    a tool with that feature unless `env.TOOLS_ENABLED === '1'`.
  - `INSTRUCTIONS` becomes `instructions(env)` and `toolsHash` takes `env`, each computed once per switch value.
    Update `server.ts:45` and every test caller listed in Current state.
  - A unit test registers a fake enabled tool with `feature: 'tools'` and shows it is listed only when the switch
    is on, and that the instructions and hash change with it.
  - The `skills.workers.test.ts` snapshot of `instructionsFor(TOOL_ORDER)` gains the six new lines and nothing
    else. The `tools/list` snapshot is unchanged.
  - `mtiLink` gains a `tool` page that takes a tool ID and uses `toolPagePath` (no second encoding), and a
    `stack` page (`/stack`).
  - In MCP-facing text the feature is called *software*, never *tool*, because agents read "tool" as an MCP
    tool.
- **ti-web:** add `TOOLS_ENABLED` to `wrangler.jsonc` (staging `"1"`, production `"0"`), `app/env.d.ts` and the
  `vars` lists in `test/wrangler.test.ts`.
  - **Routes:** `app/routes.ts` gains `tools`, `tools/p/:vendor/:product`, `tools/pkg/:type/:name` and `stack`.
    Each route file is a stub: switch off → 404; on → an `EmptyState` titled "Coming soon". `stack` checks the
    switch, then redirects a signed-out visitor to sign-in like `account`, and is `noindex` and `no-store`.
  - **`app/components/stack-button.tsx`** exports `StackButton({ toolId })`, which renders nothing for now. Tool
    pages will import it.
  - **Navigation:** `MAIN_LINKS` gains "Software" (`/tools`) after "Vulnerabilities", and the account area gains
    "My Stack" (`/stack`), both only when the switch is on (passed from the root loader).
  - **Data layer, in new files so the later web changes don't share files:**
    - `app/data/tools-types.ts`: the client method types;
    - `app/data/tools-guards.ts`: guards for every type in section 6, refusing a missing or wrongly typed field;
    - `api.server.ts` and `data.server.ts` `getData` gain the methods: site data `tools(q, kind, cursor)`,
      `tool(id, cursor)` and `versionCheck(body)`; `AccountClient` `stackList()`, `stackAdd(body)`,
      `stackPatch(id, body)`, `stackRemove(id)` and `stackActivity(cursor)`. Paths come from `toolApiPath`;
    - `app/data/fixture-tools.server.ts`: fakes for all of them (three product tools, two packages, one stack with
      two items, three activity rows), using real CVE IDs and the made-up companies the fixtures already use,
      wired into `fixture-api.server.ts` and `fixture-account.server.ts` with one line each.
- **Privacy page:** `app/lib/privacy-content.ts` gains statements, with line refs into `0006_stack.sql`, for:
  `stack_items` (what is kept and why), `stack_events` (the feed, kept 90 days), both deleted with the account,
  and `watch_events` rows with a `stack:` target (kept 30 days, as for the watchlist).

### 9. Review rules

- **`loops.json` `sensitivePaths`:** add `packages/core/src/tools*`, `packages/core/src/changes*`,
  `apps/api/src/routes/stack*`, `apps/api/src/routes/tools*`, `apps/api/src/lib/delete-user*`,
  `apps/loader/src/inbox-tables*`, `apps/web/app/routes/stack*` and `apps/web/app/lib/privacy*`.
- **`REVIEW.md`:** add a "Software registry and My Stack" section:
  - a user's stack is a list of what they run; it is never logged, never sent to analytics, never shown to
    another user, and is deleted with the account;
  - a version a user enters is never put in a URL; pages and API answers that show stack state are private and
    `no-store`;
  - every product name, vendor and title comes from outside sources and is cleaned before it reaches a page, an
    email or an agent;
  - "no record" never means "safe", and a version result of `clear` never means "safe": text says "no known
    records as of <date>" or "no known record covers this version";
  - a product match comes from names in source records and can miss or mismatch; text never claims to list
    every threat for a product;
  - learned spellings never overwrite curated ones.

## Not in scope

- Filling `products` in any parser, writing any `tools*` row, learning spellings, the backfill job, emitting
  `new_vuln` changes.
- Any registry or stack behaviour behind the stub routes: search, pages, version checks, notify matching, emails,
  the activity feed, the MCP tools' behaviour, the sitemap.
- More than one stack per user. Alerts for AI incidents. Slack or webhook delivery.
- Switching the feature on in production (`TOOLS_ENABLED` stays `"0"` there).

## Acceptance criteria

1. `pnpm build` and `pnpm test:workers` pass.
2. All three migrations apply on a fresh local D1 after the existing ones, and `schema.workers.test.ts` passes.
   A Workers test applies signals `0001`–`0004`, inserts `changes` rows with and without `quiet` and
   `event_at`, applies `0005`, finds the same rows and both indexes, and can now insert a `new_vuln` row. The
   rewritten `parseTables` gives the same final `changes` columns and checks as the migrations.
3. `@ti/core/tools`, `@ti/core/tools-api`, `@ti/core/tools-curated`, `@ti/core/changes` and the moved version
   helpers exist with the exports above, and unit tests cover every helper and example in sections 3 and 5.
4. ti-api Workers tests show, for every new route: 404 with the switch off; 401 for stack routes when signed out;
   501 otherwise; a signed MCP call with `mti:read` alone on a stack write gets 403 `insufficient_scope`; and
   `deleteUserData` removes `stack_items` and `stack_events` rows.
5. ti-mcp tests show the 19-name `TOOL_ORDER`; the six new names are not listed by `tools/list` with the switch
   on or off; the `tools/list` snapshot is unchanged; the feature filter test in section 8; and `mtiLink` builds
   `tool` links for a product, an npm scoped package and a Maven package, and refuses a bad ID.
6. ti-web tests show the four routes 404 with the switch off and render the stub with it on; `stack` redirects a
   signed-out visitor to sign-in; the navigation links appear only with the switch on; the guards accept the
   fixture responses and refuse a response with a missing field; and the privacy refs resolve.
7. A notify test shows `new_vuln` changes queue nothing for existing watchers and saved searches, and the home feed
   leaves them out.
8. `INBOX_TABLES` contains the four advisories tables and neither stack table, shown in a loader test.
9. No dependency changes, and `pnpm install --frozen-lockfile` passes.
10. No secret or account ID is added. Wrangler configs use only `${VAR}` placeholders for account values.

## Changes from the first build (round 2)

The first build passed `pnpm build` and the Workers tests. Review found one important problem, caused by this
spec, and two nits. Fix all three on the same branch:

1. **Stack item IDs are opaque (review r1-01).** The first version made the item ID base64url of the tool ID and
   version, so the version a user typed travelled in `PATCH` and `DELETE` URLs, against the rule in section 9.
   - `0006_stack.sql` is not applied anywhere yet, so change it in place: `stack_items` gains
     `id TEXT NOT NULL` and `CREATE UNIQUE INDEX stack_items_by_id ON stack_items (user_id, id)` (section 2).
   - Remove `stackItemId` and `parseStackItemId`; add `newStackItemId()` and `isStackItemId()` (section 3), with
     tests (length, alphabet, two calls differ, refuses a 21- or 23-character string and any `+`, `/` or `=`).
   - Update the Drizzle mirror (with the new index), `StackItem.id`'s comment, the web guards, the fixture fakes
     (fixed fake IDs that pass `isStackItemId`), `stackPatch` and `stackRemove` in `api.server.ts`, the schema
     and privacy tests, and the privacy line refs.
   - Add to REVIEW.md's new section: an item ID never encodes the tool or the version.
2. **`clear` needs evidence (review r1-02).** Apply the stricter rule now in section 3: a list with only
   `unaffected` or `unknown` statements, none covering the version, gives `unknown`. Add tests for that list,
   for an `unaffected` range that covers the version (gives `clear`), and keep the existing branch tests.
3. **Privacy line refs (review r1-03).** Each statement cites the exact lines of its table, including its
   primary key and indexes (`stack_events` through the `stack_events_by_age` index). Recheck every ref after
   change 1 moves the lines.

## Changes from the second build (round 3)

Round 2 was green. An independent review of the branch then found the problems below. Fix all of them on the
same branch; each needs a test that fails without the fix.

**Correctness**

1. **`productKey` makes IDs `parseToolId` refuses.** (`Microsoft`, `Microsoft .NET Framework 4.8`) gives
   `microsoft/.net-framework-4.8`, and (`Apache`, `Apache .htaccess`) gives `apache/.htaccess`, because the
   product isn't trimmed after the vendor prefix is dropped. Apply section 3 step 5 as now written. Add a test that
   runs `productKey` over a list of at least 40 awkward pairs (leading dots, `++`, `&`, dotted suffixes, vendor
   equal to product, junk after stripping) and checks that every non-null result passes `parseToolId` and that
   `toolPagePath` is non-null.
2. **"Every version affected" gave `clear`.** `{ status: 'affected', version: 'n/a' }` (also `unspecified`, `*`,
   `0`, or no version), with no upper bound, was treated as an exact match. Apply the rule now in section 3:
   such a statement can't be compared and is not evidence. Tests: that statement alone gives `unknown` for any
   version; next to a comparable statement that covers the version, `hit`; next to a comparable affected range
   that doesn't cover it, still `unknown` (an affected statement can't be compared).
3. **Vendor suffixes written with dots.** Match the trailing suffix words with dots removed, so `Foo S.A.`,
   `Foo B.V.`, `Foo S.R.L.` and `Foo Inc.` all give vendor `foo`. Tests for each.
4. **Curated rows must survive later writes.** The generic `newer` rule lets a learned write with a later
   `modified` replace `curated = 1`, `company_key` and `via = 'curated'`. Add an optional guard to `WriteRule`
   (`table-info.ts`), applied by `sql.ts` inside the upsert's `WHERE`:
   - `tools`: `AND (tools.curated = 0 OR excluded.curated = 1)`;
   - `tool_names`: `AND (tool_names.via <> 'curated' OR excluded.via = 'curated')`.
   A plan/SQL test shows a learned write does not replace a curated row, a curated write does, and a learned
   write replaces a learned row.
5. **Write cost of `tool_vulns`.** It is a rowid table with a TEXT primary key, so SQLite keeps a separate
   automatic index for the key: one insert writes four b-trees, not three. Count one more for any rowid table
   whose primary key is not a single `INTEGER` column (derive it or keep a small set in `table-info.ts`), add a
   cost test for `tool_vulns`, and fix the header comment in `schema/advisories.ts` that says every table there is
   `WITHOUT ROWID`.
6. **`packageToolId` returns IDs `parseToolId` refuses** when `normaliseName` gives null (for example
   `pkg:npm/a%20b`). Make it return `string | null`, null in that case, and update callers.
7. **`SLUG_FORM` accepts slugs `slugPart` never makes** (`a--b`, `a.-b`). A product ID part is valid only when
   `slugPart(part) === part` (or the vendor is `pkg-`). In `tools-guards.ts`, the moved-path check also allows
   `!'()*` in package names, which `encodeURIComponent` leaves as they are.

**Production honesty and the switch**

8. **The 90-day delete must exist now.** The public privacy page says the activity feed is deleted after 90 days.
   Add `DELETE FROM stack_events WHERE created_at < ?` (cutoff from `STACK_EVENT_DAYS`, using
   `stack_events_by_age`) to notify's `prune()`, cite that line from the privacy statement, and add a Workers test
   that the prune removes an old row and keeps a new one.
9. **A switched-off route must look like any unknown route.** Use `c.notFound()` in the API's switch helper so the
   404 body and headers match `app.notFound` exactly; the test compares a switched-off route's 404 with an unknown
   path's 404 (ignoring the request ID's value).
10. **Gated MCP tools must still be linted, and the docs page must follow the switch.**
    - `definitions.workers.test.ts` and `tools.workers.test.ts` run their strict-schema and description lint over
      `enabledTools({ TOOLS_ENABLED: '1' })`.
    - The docs tool list (`apps/web/app/lib/mcp-docs.ts`) gains an optional `feature?: 'tools'`, and the docs page
      leaves those out unless the web `TOOLS_ENABLED` is `"1"`.
    - `docs-mcp.test.tsx` treats a tool file that contains `feature: 'tools'` as gated: listed with the switch on,
      not listed with it off. Show both with a fake entry.

**Tests that must test the claim**

11. **The "My Stack" account link.** `tools-seams.test.tsx` only appended `signedIn` to a string. Render
    `AccountArea` inside a signed-in auth context and assert the `/stack` link appears with the switch on and not
    with it off.
12. **CHECK lists tied to the code.** Export `TOOL_VULN_VIA` and `STACK_VERSION_CHECKS` consts from
    `@ti/core/tools`, and assert them against the migrations' `CHECK` lists in `schema.test.ts`. Declare the
    partial `WHERE` on the Drizzle mirrors of `tools_by_company` and `tools_by_merge`.
13. **`parseTables` refuses what it can't read.** Throw on any `ALTER TABLE` form other than `RENAME TO` and
    `ADD COLUMN`, and on `CREATE TABLE IF NOT EXISTS`, so a future migration can't slip past the schema check.

**Small**

14. In `apps/api/src/lib/watch-events.ts`, turn the stray doc comment about `stack:` targets into a plain `//`
    comment and keep the privacy refs in step.
15. `loops.json` `sensitivePaths` gains the switch files: `apps/api/src/lib/tools-switch*`,
    `apps/web/app/lib/tools-switch*` and `apps/mcp/src/tools/index*`.
