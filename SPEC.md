# SPEC: build the licence-on not-built sources (CPE dictionary, MIT AI Risk); UK ICO stays unbuilt

Dispatch task_e3e3b89897de. Base `main` `4302bfe`. Plan and measurements: `docs/plans/unbuilt-sources.md` (PR #96).

## Problem

Nine sources show `not-built` on staging. Three have licence `on`: `cpe-dictionary`, `mit-ai-risk`, `uk-ico`. The
six `ask` sources wait on written permission and are out of scope.

## Behaviour

1. **`cpe-dictionary`** (NVD CPE API 2.0, `since`, daily, NVD notice).
   - Parser `cpe-dictionary` folds CPE names to products: one `CpeProductRecord` per `cpe:<part>:<vendor>:<product>`,
     the newest name in a document winning. The name is the English title with the version removed, only when
     the version appears as a word; otherwise the name is skipped, never guessed. A `deprecatedBy` that names
     exactly one other product is `renamedTo`.
   - Rows land in a new table `cpe_products` (ti_advisories, migration 0009), `newer` on `modified`.
   - `since.firstLoad.url`: with no cursor, the pattern hands the daily feed (`nvdcpe-2.0.tar.gz`) to the
     `first-load` job and starts the cursor a day back. The job reads it with a new `tar-json` shape; a skipped
     entry, a chunk that fails to parse, or no JSON fails the job (no partial load).
   - `isHeavySource` counts it, so its first run is held to `FIRST_RUN_HEAVY_PER_TICK`.
2. **`mit-ai-risk`** (`heavy`, monthly, CC BY 4.0).
   - `heavy.version` reads the sheet id from `airisk.mit.edu/risks`; a `{version}` in `heavy.url` builds the
     CSV export URL (only `[A-Za-z0-9._-]` is put in).
   - Parser `mit-ai-risk` gives `airisk` techniques: domains `AIR-n`, subdomains `AIR-n.m` / `AIR-n.X`, risks
     `AIR-<entry_id>` (parent the subdomain). Code `X` (not coded) gives no parent. Another tab (no header) fails.
3. **`uk-ico`** stays unbuilt: every ico.org.uk path answers a Cloudflare challenge. Its stub and
   `fixtures/uk-ico/SOURCE.md` say so, with the owner's options.

## Review fixes (fresh review of #97)

4. The first since cursor after a feed first load is the feed's build time (`firstLoad.asOf`, zoned), checked by
   ti-api (a UTC instant, not in the future, at most 30 days old); without `asOf` it stays a day back.
5. Sources that call one service share one request budget (`rateLimit.shared`, `rate_budget` in ti_control):
   `nvd` and `cpe-dictionary` together send at most 4 NVD requests per 30 s.
6. A source whose data no page shows (`storedOnly`) has health `stored`, never `live`; the homepage live count
   leaves it out.
7. Parser skip counts (`ParseResult.skipped`) are logged by the collector step and the E2B job.

## Out of scope

- Showing `airisk` techniques or CPE product names in the API, web or MCP (the API's framework lists are fixed;
  `cpe_products` is read by the product-data change, not built yet).
- Every `ask` source.
