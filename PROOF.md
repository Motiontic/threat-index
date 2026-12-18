# PROOF: CPE dictionary and MIT AI Risk wired; UK ICO left unbuilt with the reason

Builds the two licence-`on` sources from the plan in #96 (`docs/plans/unbuilt-sources.md`, measured live on 18 Dec
2026). This PR includes the plan commit; merging #96 first or this alone gives the same tree.

| Source           | Before      | After                                                                                                     |
| ---------------- | ----------- | --------------------------------------------------------------------------------------------------------- |
| `cpe-dictionary` | `not-built` | `since` on the CPE API (~1,400 names/day); first load from the 86 MB daily feed in E2B                    |
| `mit-ai-risk`    | `not-built` | `heavy`, monthly; sheet id read from airisk.mit.edu/risks; 3,400 risks, 7 domains and 31 subdomains in V5 |
| `uk-ico`         | `not-built` | `not-built`, now with the reason: ico.org.uk answers a Cloudflare challenge (403) to every path           |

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

## Testing

- `pnpm build` (Biome, check-no-fetch, `tsc`, unit tests): green, 2,263 passed, 3 skipped.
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

- **Migration** `advisories/0009_cpe_products.sql` (new table only). Flag for a human reviewer.
- **D1 writes:** the CPE first load is about 230,000 rows at first-load priority (cap 1,000,000 a day); steady
  state about 1,400 upserts a day. MIT: about 3,450 rows once, then only on a new release.
- **E2B:** one 50-minute job parses 14 chunks of ~52 MB, each held whole (3 GB heap). Not yet run on real data.
- **MIT tab id** is fixed (`gid=962737254`). A release that recreates the tab makes the run fail (shown as
  `failing`), and the fix is one line.
- **Not shown yet:** `airisk` techniques and `cpe_products` are stored, not served. The API's framework lists
  filter them out, so nothing half-shown leaks.
- No licence-`ask` source is built. No secrets, no `.env`.

## How to revert

Revert the PR. The `cpe_products` table stays (migrations are never edited); with the source reverted nothing
writes to it, and it can be dropped by a later migration if wanted. `airisk` rows in `techniques` are inert.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
