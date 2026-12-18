# PROOF: CPE dictionary and MIT AI Risk wired; UK ICO left unbuilt with the reason

Builds the two licence-`on` sources from the plan in #96 (`docs/plans/unbuilt-sources.md`, measured live on 18 Dec
2026). Rebased on `main` after #96 merged.

| Source           | Before      | After                                                                                                     |
| ---------------- | ----------- | --------------------------------------------------------------------------------------------------------- |
| `cpe-dictionary` | `not-built` | `since` on the CPE API (~1,400 names/day); first load from the 86 MB daily feed in E2B                    |
| `mit-ai-risk`    | `not-built` | `heavy`, monthly; sheet id read from airisk.mit.edu/risks; 3,400 risks, 7 domains and 31 subdomains in V5 |
| `uk-ico`         | `not-built` | `not-built`, now with the reason: ico.org.uk answers a Cloudflare challenge (403) to every path           |

Both built sources show as `stored` (not `live`) on /sources until a page reads their data.

## What changed

- **Records and tables.** `CpeProductRecord` → new table `cpe_products` (ti_advisories `0009_cpe_products.sql`, no
  secondary index, `newer` on `modified`), in `WRITE_ORDER` and `INBOX_TABLES`. `TechniqueRecord.framework` gains
  `airisk` (no migration: `framework` has no CHECK).
- **Patterns.** `since.firstLoad.url`: a first run hands that feed to `first-load` (cursor a day back). `heavy.url`
  takes `{version}` (`heavyUrl`, `[A-Za-z0-9._-]` only). A job started by hand without the URL refuses a
  `{version}` template.
- **E2B.** `tar-json` input shape: download (≤ 512 MiB), stream, parse each `.json` entry (≤ 128 MiB, ≤ 200) as one
  document. Any skipped entry, failed document or empty feed fails the job.
- **Planner.** `isHeavySource` counts a `since` source with `firstLoad`. Heavy first runs: 18 sources now, 9 ticks
  (27 h) at 2 per tick; the coverage test asserts all start within two days (was: within 8 ticks).
- **Parsers.** `cpe-dictionary`, `mit-ai-risk`; `readCsv` exported from `exploit-db` for reuse.

### Review fixes

- **First cursor from the feed's build time.** `since.firstLoad.asOf` names a small file holding the feed's build
  time (`nvdcpe-2.0.meta`: `lastModifiedDate:2026-12-17T23:50:00-05:00`). The job reads it before the download,
  requires a zone (the chunk's own `timestamp` has none and is US Eastern), and sends it as the manifest cursor.
  ti-api accepts that cursor only for a `first-load` of a source with `asOf`, and only a UTC instant no later
  than now (10 min skew, clamped) and no older than 30 days (`packages/core/src/feed-cursor.ts`); anything else
  fails the job with `bad cursor`. The first API window then starts where the snapshot ends: no re-read, no gap.
- **One NVD budget across sources.** `rateLimit.shared: 'nvd'` on `nvd` and `cpe-dictionary`. Before each
  request http.ts takes a slot in `rate_budget` (ti_control, new `control/0007_rate_budget.sql`): at most
  `perMinute / 2` = 4 per 30 s window for the whole group, across steps and Workers, by one upsert. A full window
  is waited out up to 3 times, then the step stops `rate-limited` and resumes from its cursor; a budget read that
  fails sends nothing. Each take is counted on the D1 write meter; the watchdog prunes rows older than a day.
- **Honest health.** New state `stored`: synced within target, but `storedOnly` in the registry says no page shows
  the data. `healthCounts` reports it apart, so the homepage's live count leaves it out. /sources says "Stored,
  not shown yet"; /ops ranks it after live.
- **Parser skip count logged.** `ParseResult.skipped` is summed and logged by the collector step
  (`parser skipped rows`) and by the E2B job (`documents parsed`, `skipped`).

## Testing

- `pnpm build` (Biome, check-no-fetch, `tsc`, unit tests): green, 2,277 passed, 3 skipped.
- Review-fix tests: `packages/core/src/feed-cursor.test.ts`; `e2b/jobs/src/load-shapes.test.ts` (the manifest
  cursor is `2026-12-18T04:50:00.000Z` from the real `.meta` shape; a missing meta, no build time or a zoneless one
  fails before the download); `packages/patterns/test/http.test.ts` (two sources on one virtual clock stay at
  ≤ 4 per 30 s with the shared budget and go over without it; give up after 3 full windows; fail closed);
  `packages/core/src/rate-budget.test.ts`; `packages/core/src/source-health.test.ts` and
  `apps/web/test/source-counts.test.ts` (`stored`); `packages/parsers/test/sources-ai-events.test.ts` (both
  sources are `storedOnly`). Workers tests (Witness only): `apps/api/test/internal-jobs.workers.test.ts` (the
  build time is stored; future, too old, zoned, pair or a source without `asOf` refused),
  `packages/db/test/rate-budget.workers.test.ts` (12 parallel takes on real D1 grant 4; pruning),
  `apps/collector/test/step.workers.test.ts` (skip count logged).
- New tests: `packages/parsers/test/cpe-dictionary.test.ts` (real feed chunk and API page, name derivation,
  renames, the `since` first-load hand-off and a mid-window page), `packages/parsers/test/mit-ai-risk.test.ts`
  (real V5 rows, wrong tab, bad rows, unknown columns, the heavy pattern with the real landing page),
  `packages/linker/src/map/cpe-product.test.ts`, `packages/patterns/test/heavy.test.ts` (`heavyUrl`),
  `e2b/jobs/src/load-shapes.test.ts` (`tar-json`: rows written; failures write no inbox),
  `apps/collector/test/pure.test.ts` (`isHeavySource`).
- **Full-data checks** (run locally on the real downloads, not committed): the MIT parser on the whole V5 export
  (2.8 MB) gives 3,438 records (7 domains, 31 subdomains, 3,400 risks), 0 skipped, no unknown columns. This
  caught ids with three-digit documents and up to six parts (1,118 risks) that the first id rule dropped. The CPE
  parser on 57,984 real names from the feed gives 7,760 products (of 8,155 distinct; 95% named), skips 3,813 names
  whose title lacks the version, finds 469 renames, in 102 ms.
- Fixtures are trimmed real data (`fixtures/*/SOURCE.md` says what was cut); nothing hand-written.
- Workers tests (`make ci` on Witness): the schema test picks up `cpe_products` from the migration; the
  first-run coverage test changed as above.
- Not run: the staging round trip (needs deploy). After merge, check on /sources that `cpe-dictionary` starts a
  `first-load` job and `mit-ai-risk` a `big-file` job, and `SELECT COUNT(*) FROM cpe_products` (expect roughly
  230,000, estimated from a 66k-name sample) and `SELECT COUNT(*) FROM techniques WHERE framework = 'airisk'`
  (expect 3,438 for V5).

## Risk

- **Migrations** `advisories/0009_cpe_products.sql` and `control/0007_rate_budget.sql` (new tables only). Flag for
  a human reviewer.
- **NVD pacing** is now shared: `nvd` and `cpe-dictionary` together send at most 4 requests per 30 s, so each may
  run slower than before when both are busy. Each request adds one ti_control write (metered).
- **D1 writes:** the CPE first load is about 230,000 rows at first-load priority (cap 1,000,000 a day); steady
  state about 1,400 upserts a day. MIT: about 3,450 rows once, then only on a new release.
- **E2B:** one 50-minute job parses 14 chunks of ~52 MB, each held whole (3 GB heap). Not yet run on real data.
- **MIT tab id** is fixed (`gid=962737254`). A release that recreates the tab makes the run fail (shown as
  `failing`), and the fix is one line.
- **Not shown yet:** `airisk` techniques and `cpe_products` are stored, not served. The API's framework lists
  filter them out, so nothing half-shown leaks, and both sources show `stored`, not `live`.
- No licence-`ask` source is built. No secrets, no `.env`.

## How to revert

Revert the PR. The `cpe_products` and `rate_budget` tables stay (migrations are never edited); with the source reverted nothing
writes to it, and it can be dropped by a later migration if wanted. `airisk` rows in `techniques` are inert.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
