EPSS and CISA Vulnrichment now load end to end. EPSS goes through its daily E2B job (`epss-diff`) into four new
`ti_vulns` tables: current score, the history of replaced values, per-day file stats, and the CISA ADP decision.
Vulnrichment is pulled from `cisagov/vulnrichment` on the CVE List tick. Both feed package-check priority, the entry
API and page, and `mti_get_entry`. `/v1/sources` and `/ops` count a completed job as a success, so EPSS no longer
shows "Never". Spec: `SPEC.md`.

## Why both showed "Never · skipped"

- **EPSS:**
  - Collector steps were always `skipped` ("source has no pull config yet").
  - The real loader, the `epss-diff` job, completed 23 times on staging but wrote only the lake part and `epss_band`
    changes.
  - 0 of 465,714 `vulns` rows had a score. An EPSS-only upsert would also be dropped by the `newer` rule on
    `vulns.modified`.
  - `/v1/sources` ignored jobs.
- **CISA Vulnrichment:**
  - Every step was skipped by design ("read from CVE List records").
  - SSVC came only through CVE List records, as signals, with no stored decision or provenance.
  - CVE List itself has been failing on staging since 2026-12-16 (GitHub 429; another lane).

## Testing

- **Rebased on `main` 15cab93 (#85, Witness CI).**
  - The only conflicts were this loop's own `SPEC.md` and `PROOF.md`, kept as this PR's. #85's files (`Makefile`,
    `scripts/ci/`, `witness/`, docs, `CLAUDE.md`) are exactly as on `main`.
  - `pnpm build` after the rebase: **2,099 passed, 3 skipped, 0 failed**. #85's launch fix cleared the
    out-of-memory failure below.
  - The PR is built by Witness.
- **`pnpm build`** before the rebase, on this Mac (node v22.24.0, a6438a4): Biome, `tsc` and the unit tests run.
  - Result: 2,093 passed, 1 failed, 3 skipped.
  - The one failure is `e2b/jobs/src/launch.test.ts` "a real out-of-memory abort under a small heap is reported as
    such". It fails the same way on base `1caa4a7` on this Mac, and this branch doesn't touch it.
  - Evidence: `proof/build-threat-index.txt`, `proof/base-failures.txt`.
- **Full `make ci` in E2B: all 6 steps pass.**
  - Setup: template `ti-loop-runner`, Linux x86_64, Node 22.23.3, `TI_LOOP_SANDBOX=1`. This is the way PR #85 ran it:
    #85's `Makefile` and `scripts/ci/run.sh` (546edfb, now on `main` as 15cab93) laid over this branch's tree, which went
    in as a git bundle. The app's E2B key started the sandbox and never entered it, and the sandbox was killed
    after the run.
  - Results:
    - node, lint, no-fetch and typecheck pass.
    - Unit tests: 169 files, **2,096 passed, 3 skipped, 0 failed**. The launch OOM test passes on Linux, as in #85.
    - Workers tests: 62 files, **1,173 passed**.
    - `@ti/web` smoke: 32 routes pass (fixtures and api).
  - Evidence: `proof/ci-e2b-run2.txt` (commit 59e3781 plus the regenerated snapshot committed after it).
- **The first E2B run (a6438a4) failed 4 Workers tests**, all fixed (`proof/ci-e2b-run1.txt`):
  1. `/v1/admin/ops`: a running `first-load` job overrode its run's `ok`.
     - Cause: my rule let any job at or after the latest run set the status.
     - **Code fixed, test unchanged.** A job decides the last-run status only for a source loaded by its own daily
       job (EPSS) or one with no run. A heavy hand-off keeps its run's status. Same rule in `/v1/sources`.
  2. Package check "one batch each for vulns": my EPSS/SSVC read was a second round trip to `ti_vulns`.
     - **Code fixed, test unchanged.** The risk columns now ride in the existing vulns statement as LEFT JOINs by
       primary key, so the query-plan test still finds `SEARCH vulns USING PRIMARY KEY`.
  3. Entry credits: EPSS was credited for the legacy `vulns.epss` value.
     - **Code fixed, test unchanged.** EPSS is credited only for a score from the `epss` table, as main does for
       the legacy column, which is NULL in all loaded data.
  4. MCP tool-list snapshot: `mti_get_entry` has a new description and two new output fields, `epssDetail` and
     `ssvc`.
     - **Snapshot regenerated** in E2B (`vitest -u`) and checked: only `mti_get_entry` changed (description and
       `outputSchema`, fields added, none removed), and the tool order is unchanged.
- **New unit tests:**
  - `packages/core/src/epss.test.ts`
  - `packages/parsers/test/vulnrichment.test.ts`, with two real upstream files as fixtures
  - `packages/linker/src/map/vulnrichment.test.ts`
  - `e2b/jobs/src/jobs/epss-diff.test.ts`. Covers:
    - first run with backfill;
    - later run;
    - deletion guard;
    - never going back in time;
    - backfill only once (durable marker);
    - CVEs scored only on backfill days;
    - header validation.
  - `apps/api/test/source-runs.test.ts`
  - `apps/api/test/risk.test.ts`
  - `apps/mcp/test/risk-format.test.ts`
  - Two cases in `packages/sources/src/registry.test.ts`
  - `scripts/measure-epss-cost.test.ts` (skipped unless `EPSS_DIR` is set)
- **Correctness samples.** Each draws 50 items with `random.Random(20261217).sample`, with no replacement and no
  filtering.
  - **EPSS:** 50 CVEs from FIRST's `epss_scores-2026-12-16.csv.gz` (428,382 rows), compared with
    `api.first.org/data/v1/epss?cve=…` (all dated 2026-12-16).
    - Result: **0 mismatches** in score, percentile or date.
    - Evidence: `proof/epss-sample.json`.
  - **Vulnrichment:** 50 files from `cisagov/vulnrichment` at `f4e86d1` (240,165 files). This branch's parser and
    linker (`parseVulnrichmentRecord` → `vulnrichmentRows`) were compared with an independent Python read of the
    same JSON.
    - Result: 50 rows expected, 50 produced. **0 mismatches** in exploitation, automatable, technical impact, SSVC
      version, KEV date, CVSS score/version/vector, CWE and ADP `dateUpdated`.
    - One documented normalisation: `ssvc_at` is stored at millisecond precision, while upstream has microseconds.
      Compared raw, all 50 differ in those sub-millisecond digits only.
    - Evidence: `proof/vulnrichment-sample.json`.
  - Both samples check parsing against upstream. Neither checks rows in staging D1 (see "Not yet measured").
- **EPSS budget:** measured with the job's own code on FIRST's real dated files (`scripts/measure-epss-cost.test.ts`,
  `EPSS_DIR` = 15 downloaded days).
  - **First run with the 14-day backfill: 486,776 rows.** That is 428,382 current + 58,393 history + 1 day row, or
    30% of the 1.6M daily D1 write budget and under the 1M first-load cap. Evidence: `proof/epss-first-run-cost.txt`.
  - A 30-day backfill measured 1,110,903 rows (69%) and was rejected. Evidence: `proof/epss-first-run-cost-30d.txt`.
  - Steady state (12-03..12-16): 1,707–14,282 history rows plus the changed current rows a day. 12-15→12-16 had
    3,839 changed and 1,077 new.
  - FIRST re-scores in full on model days (2026-11-25 and 2026-12-01 each had about 286k changes). That costs about
    570k rows on such a day, still under budget.
- **Freshness, from the design and staging's job history:**
  - FIRST stamps the day's file at about 12:00–12:03Z.
  - The staging `epss-diff` job starts at 14:45Z and finished between 14:49 and 14:52Z on 2026-12-12..16
    (`wrangler d1 execute ti_control_staging --remote`, read-only).
  - So the lag is **about 2.8 h** from FIRST's score date to the job finishing, plus the loader's queue time.
  - `/ops` flags EPSS as late after 2× its daily cadence.
  - Vulnrichment follows the 3-hourly CVE List tick.
- **Reviews:**
  - Fresh-context review, round 1: 1 blocking finding (a stale Workers skip-reason test) and 5 non-blocking, all
    fixed or closed with a reason. Evidence: `proof/review-1.md`.
  - Round 2 re-checked the fix commit. Evidence: `proof/review-2.md`.
  - Security review: no blocking findings. Of the 4 non-blocking, 2 were fixed, 1 is a follow-up and 1 is intended.
    Evidence: `proof/security-review.md`.
- **Staging preview** (`pnpm preview --migrate`, `proof/preview.txt`, uploaded at 4159e15, before the two small round-2 fixes):
  - Migration `0004_epss_vulnrichment.sql` is applied to `ti_vulns_staging`; it was the only pending migration on
    any staging DB.
  - On https://epss-vulnrichment-ti-api-staging.intraface.workers.dev:
    - `/v1/health` returns ok.
    - `/v1/sources` shows **EPSS with `lastSuccess` 2026-12-16T14:50:22Z**, taken from its completed job; it was
      "Never".
    - `/v1/entries/CVE-2024-21762` returns 200 with the new fields.
  - **The four new tables are empty**: `epss` 0, `epss_history` 0, `epss_days` 0, `vulnrichment` 0. A preview gets
    no cron or queue events. They fill after a staging deploy: EPSS at the next 14:45Z job, Vulnrichment at the next
    3-hourly tick (a first-load E2B job, since there is no cursor yet).
- **QA:** no browser QA. This repo forbids local servers on a laptop, and staging has no data in the new tables
  yet. The entry-page blocks are covered by typecheck and by guards that drop malformed data.

### Existing tests changed (each one is an expected effect of the change)

- `packages/db/src/tables.test.ts`: table count 41→45 and `WRITE_ORDER` 22→26 for the four new tables, plus new
  rule assertions.
- `test/db-tables.test.ts`: 41→45 for the new tables.
- `packages/parsers/test/sources-cve-nvd.test.ts`: the cisa-vulnrichment parser changes from `cve-json5` to
  `vulnrichment`, and `pull` from undefined to the git block. This is the intended spec change.
- `e2b/jobs/src/jobs.test.ts`:
  - "emits only hot band changes" now filters to `changes` rows, because the inbox also carries scores.
  - "finds no previous day and writes an empty manifest" is renamed "…sends no changes" and asserts no change rows,
    because the manifest is no longer empty.
- `e2b/jobs/src/test-support.ts`: the fake API returns no rows for a table it has none of, instead of throwing.
- `apps/collector/test/source-gaps.workers.test.ts`: the `cisa-vulnrichment` / "read from CVE List records" case
  becomes `epss` / "loaded by its daily job". cisa-vulnrichment now has a pull, so that reason no longer exists.
- `apps/collector/test/planner.workers.test.ts`: one new case (no cron plans `epss`; a never-run
  `cisa-vulnrichment` is due).
- `apps/mcp/test/__snapshots__/tools.workers.test.ts.snap`: regenerated for `mti_get_entry`'s new description and
  output fields (see the first E2B run above).
- `apps/api/test/source-runs.test.ts`: a test new in this PR. The osv case now expects its run's `heavy` status,
  following the narrowed job rule. Two cases were added.

## Not yet measured

- **Rows loaded vs upstream** (`epss` rows vs the day's line count, 428,382 on 2026-12-16; `vulnrichment` rows vs
  240,165 files). This needs the branch deployed to staging (merge → CI → deploy) and one job or pull to run. Then:
  - `SELECT COUNT(*) FROM epss`
  - `SELECT upstream_rows, bad_rows, written FROM epss_days ORDER BY day DESC LIMIT 1`
  - `SELECT COUNT(*) FROM vulnrichment`
  - Each on `ti_vulns_staging`.
- **Measured freshness** after load: `epss_days.fetched_at` vs `score_date`, and `vulnrichment.fetched_at` vs
  `modified`.
- **A 50-CVE check of rows in staging D1** against FIRST and upstream JSON, once loaded. The samples above check
  parsing only.
- **The Vulnrichment tarball size**, not measured. It is estimated at about 2 GB from CVE List's average file size.
  The cap is 5 GiB and 400k files.

## Risk

- **Sensitive paths** (from `gloop risk`) need a human reviewer:
  - `packages/db/migrations/vulns/0004_epss_vulnrichment.sql` (four new tables; already applied to staging by the
    preview)
  - `apps/api/src/routes/internal-jobs.ts` (`epss` readable by kind `epss-diff` only)
  - `apps/loader/src/inbox-tables.ts` (four writable tables)
  - `apps/mcp/src/tools/mti_get_entry.ts` and `risk-format.ts`
  - `packages/sources/src/registry.ts` (`loadedBy`) and its test
  - `packages/sources/src/sources/epss.ts` and `cisa-vulnrichment.ts`
- **D1 budget on the first day after deploy:**
  - The EPSS first run is about 487k rows.
  - The Vulnrichment first load is about 240k `vulnrichment` rows, plus the same files' CISA-ADP `vulns` upserts and
    SSVC signals. That is roughly 525k, not measured.
  - Together, about 1.0M of the 1.6M daily budget. The loader defers over-budget chunks, never drops them.
- **GitHub requests:** after its first load, Vulnrichment uses the git pattern's compare plus raw-file fetches (up to
  300 files a step; a larger diff goes to an E2B job). These go through the GitHub guard from #80: 1,000 an hour,
  stopped for the day after a 403/429. They share that budget with CVE List, which is currently stopped on staging
  by a 429, so Vulnrichment will be stopped with it until the guard resets.
- **Once #88 (github-guard-host) lands, neither source needs anything more.**
  - EPSS makes no GitHub requests at all: it downloads from `epss.empiricalsecurity.com`.
  - Vulnrichment makes the same kinds of requests as CVE List: `api.github.com` compare and `raw.githubusercontent.com`
    files. #88 helps it with no change here:
    - stops are per host;
    - raw requests carry the token;
    - the cap is 4,000 an hour, one total across hosts.
  - Expected use: CISA updates a few hundred files a day, so each 3-hourly step needs 1–2 compare pages and at most
    300 raw files. That is well under the cap, even with CVE List in the same hour. A larger diff goes to an E2B
    job, not to per-file requests.
  - What still holds after #88: a 429 on a host stops CVE List and Vulnrichment together for that host, which is the
    intended behaviour. Watch `/ops` after both land.
  - The two migrations don't clash (`vulns/0004` here, `control/0004` there; numbering is per database folder), so
    they can merge in either order.
- **EPSS edge cases (accepted):**
  - The loader writes a run's chunks independently. For a short time after a run, the `epss_days` row can be in
    before some score rows, so "as of" can be up to one run ahead.
  - If the loader lags a full day, the next run compares against stale stored rows, and that day's replaced value
    is not recorded in history.
  - The first-run marker is written just before the inbox. If that inbox write fails, the next run does not
    backfill: delete `lake/epss/epss/state/scores-sent.json` to backfill again.
  - The `MAX_EPSS_ROWS` throw (2M) has no unit test.
- **Display:**
  - `epssDetail` and `ssvc` appear only when their source's display mode is `full`.
  - The bare EPSS score and the package-check ranking need the source shown (not `hidden`).
  - EPSS stays licence `ask`, on and credited. FIRST's terms are noted in `DATA_LICENSES.md`: free use, attribution
    requested, the API not for bulk downloads (this job uses the daily CSV).
- **Overlap with other lanes:**
  - `apps/api/src/routes/sources.ts` and `apps/api/src/lib/ops.ts` (lane C territory) now merge job status into
    last success and last run.
  - The CVE List parser still emits Vulnrichment rows from the same ADP container. Turning off the
    `cisa-vulnrichment` ingest hides the data but does not stop those rows (CC0; display is gated).
- **Security follow-up (non-blocking):** the loader's inbox table allowlist is shared by all job kinds, as before
  this change. Per-kind write lists would stop a compromised sandbox of another kind writing EPSS or SSVC rows.

## How to revert

- Revert the merge commit. Nothing else depends on the new tables, job output, routes or blocks; `vulns.epss` (always
  NULL) stays the fallback.
- The migration only adds tables. Leave them in place after a revert: unused, and never edited. To clear the data,
  run in `ti_vulns`: `DELETE FROM epss; DELETE FROM epss_history; DELETE FROM epss_days; DELETE FROM vulnrichment;`.
  Also delete `lake/epss/epss/state/scores-sent.json` in R2 so a later re-land backfills again.
- To stop loading without a revert, set the KV override `ingest: false` for `epss` and/or `cisa-vulnrichment`.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
