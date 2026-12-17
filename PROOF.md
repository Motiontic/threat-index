# PROOF — broken-feeds (Lane C)

One root-cause pass over the failing feeds, one health rule for every source, an alert when a source misses its
freshness target, and a homepage count computed from that health instead of the hard-coded "55 public sources".
Spec: `SPEC.md`. Branch `feat/broken-feeds`, base `main` `1caa4a7`.

Evidence lives outside the repo, in the session scratch folder `bf/` (called `$E` below). Every D1 number came
from a read-only `npx wrangler d1 execute <db> --remote --json --command "SELECT …"`; the output file is named
next to each number.

## Root cause

There is no single shared fault in the heavy hand-off path (collector `heavy.ts` → `/internal/jobs` → E2B job → R2
inbox → loader). Instead there are separate faults: one in how success is counted (R1), one data-shape bug per
feed (R2–R5) and a Worker memory blow-up in Red Hat's in-Worker step (R8). The GitHub guard on staging (R6) is a
further problem. All of them show the same symptom: a cursor that never
moves, while `/sources` still shows "On".

| #   | Fault                                                                                                                                                                                                                                                                                                                                                        | Evidence (file in `$E`)                                                                                                                                                                                                                                                                         | Fix                                                                                                                                                                          |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R1  | A run that hands work to E2B ends `heavy`. `/v1/sources` never counted that as a success, so Nuclei, JVN and Red Hat showed "Never" or a stale date even while their E2B jobs completed. `/ops` and the watchdog counted the hand-off itself as success, which hid failed jobs.                                                                              | Production `jobs`: nuclei-templates 104 completed first-loads, red-hat 30 completed big-files, jvn 23 completed first-loads (`q1.json`–`q4.json`, `sources.html` / `rows.json`).                                                                                                                | A single rule in `packages/core/src/source-health.ts`, used by `/v1/sources`, `/ops` and the watchdog.                                                                       |
| R2  | `link()` built its rows with `rows.push(...array)`. An Ubuntu batch yields ~275k rows, which is over V8's argument limit (~110k).                                                                                                                                                                                                                            | Production: 140 Ubuntu job failures with "Maximum call stack size exceeded", 28 Nov 21:01 → 17 Dec 06:01. The cursor has been stuck at 2026-11-24T14:53:27Z. Sample of 25 Ubuntu records (`random.seed(17)`): `affected` per record has mean 55, median 8, max 258 (`ubuntu-sample-stats.txt`). | `packages/linker/src/link.ts` appends rows in a loop.                                                                                                                        |
| R3  | When every document in a Red Hat change-list window was over 10 MiB, the job threw "every document was over the size limit". The cursor stayed put, so every run retried the same documents.                                                                                                                                                                 | Production: 69 failures, 4–15 Dec. Staging: 54 failures; cursor stuck at 2026-12-11T17:38:18 `2024/cve-2024-28752.json`. The next documents are kernel VEX files of 10.7–13.0 MB.                                                                                                               | Limit raised to 32 MiB (`e2b/jobs/src/lib/http.ts`). Documents still over the limit are written to `jobs/<id>/skipped.json`, the job completes, and the watchdog lists them. |
| R4  | Since 7 Dec, upstream commits `MAL-0000-*` placeholder files with no `id`. The parser threw on the missing id, the step failed permanently and the cursor stopped.                                                                                                                                                                                           | Production and staging cursors stuck at `5266c4b`. Next commit `a0f7bf4` adds only id-less placeholders (`ossf-sample.json`).                                                                                                                                                                   | `packages/parsers/src/osv-malicious.ts` skips a placeholder path only when the parsed document itself has no `id`.                                                           |
| R5  | The CWE version check read the first 4 KB of `downloads.html`. "CWE List Version 5.1" sits at byte 10,702.                                                                                                                                                                                                                                                   | 182 production failures; production holds 0 CWE techniques. First 4,096 bytes give NOT FOUND, first 65,536 give 5.1 (`cwe-version-check.txt`).                                                                                                                                                  | `packages/sources/src/sources/cwe.ts` reads 64 KB. **Sensitive path.**                                                                                                       |
| R6  | Staging only: PR #80's guard stops every GitHub request until UTC midnight on any 403/429. The stop on 17 Dec was a 429 at 00:00:26, while the API budget still had 4,975 of 5,000 requests. Raw-file fetches go out without a token, so the likely source is raw.githubusercontent.com, but the stored reason doesn't name the host, so this is not proven. | Staging `github_stop` and `github_budget` (`s1.json`–`s9.json`). Production runs the 30 Nov build, which has no guard (migrations 0001–0002 only). **PR #80 did not break production feeds.** On staging it stops all ten git sources on most days.                                             | The stop reason now names the host (`status 429 from raw.githubusercontent.com`). Changing the guard's behaviour is left to the owner (below).                               |
| R7  | Ten sources with licence on/ask but no pull config showed "On · Never".                                                                                                                                                                                                                                                                                      | Registry.                                                                                                                                                                                                                                                                                       | Shown as "Not built yet" and counted as "coming".                                                                                                                            |
| R8  | Production since 17 Dec 00:01: whole queue batches dead-letter with no error stored ("dead-lettered after 6 attempts: none"). Cause: Red Hat steps run the Worker out of memory.                                                                                                                                                                             | Production `runs`; collector tail at 09:00.                                                                                                                                                                                                                                                     | 8 MiB body budget per Worker step (see "R8" below).                                                                                                                          |

## What changed

- **Source health** (`packages/core/src/source-health.ts`). Each source gets one of these states:
  - `live`
  - `behind`: last success older than its freshness target
  - `failing`: the newer of the latest run and latest load job failed
  - `not-built`
  - `off`: the licence keeps it off
  - `paused`: an operator KV override

  A successful sync is a run ending `ok`/`unchanged` or a completed `first-load`/`big-file` job. Freshness target: 6 h for 3-hourly sources, otherwise two cadence cycles. Both reads look back 200 days.
- **`/v1/sources`** gains `health` and `freshnessTargetHours`. Error text stays on `/ops`. If the KV settings read fails, health is omitted rather than guessed.
- **`/sources` page:**
  - Status column (Live / Behind its target / Failing / Not built yet / Off until written OK / Paused).
  - Freshness-target column.
  - Headline counts.
  - "Never" is gone.
- **`/ops`:** Health column with reason and lag/target; failing sources first.
- **Watchdog:**
  - New first group, "Missed freshness target" (state, lag, target, reason).
  - "Late sources" counts completed load jobs, not `heavy` runs.
  - New list of load jobs that skipped oversize documents.
- **Homepage hero:** "Updated every 3 hours from N live public sources, M more coming", computed from `/v1/sources` health. With no health it names no number. The footer drops its hard-coded total. The nav badge still shows the length of the /sources list.
- **Fixes:** R2–R5 as above. R6: the stop reason names the host.

## Testing

- `pnpm build` from the repo root, rebased on `main` `c1c10f7` (after #89, EPSS and CISA Vulnrichment, and #86, fix
  commits): 2,184 passed, 3 skipped, 0 failed. #86 touched no file this branch changes.
- **Merged with #89.** #89 moved `lastSuccess` and `lastRunStatus` into `apps/api/src/lib/source-runs.ts`
  (`readRunState`: all time, runs and completed jobs) and taught `/ops` the same job rule. This branch keeps that
  and adds only the health fields:
  - `/v1/sources`: `lastSuccess`/`lastRunStatus` come from `readRunState`; `health` and `freshnessTargetHours` from
    the health rule.
  - `/ops`: `lastRun` and `lastSuccess` are #89's (all time, jobs included); `late` and the health fields are the
    health rule's.
  - `link()`: #89's Vulnrichment ADP rows go through the same loop-based `append` (no `push(...)` spread).
  - EPSS has no pull config; it is loaded by its daily job (`loadedBy`). `healthSourceOf` (new, in
    `packages/core/src/source-health.ts`, used by `/v1/sources`, `/ops` and the watchdog) counts such a source as
    built, so it is not listed as "coming". New test: `healthSourceOf` in `source-health.test.ts`.
- The earlier Mac-only `launch.test.ts` out-of-memory failure is fixed on `main` by #85.
- **Witness CI** (`make ci`): the first build, MTI-3, failed 2 tests. Both are fixed at the cause and no test was changed:
  - `apps/api test/public-api.workers.test.ts › 8. sources` (`lastSuccess` undefined). This branch had taken
    `lastSuccess` and `lastRunStatus` from the 200-day health window, so a source whose last success is older
    than that lost the field. That was not intended: both fields are the public contract (MCP, docs) and are
    again read all time (now through #89's `readRunState`). Only `health` and `freshnessTargetHours` use the window.
  - `e2b/jobs/src/load-shapes.test.ts › archive first load` (a new `job-*` directory in the temp directory).
    Test files run at the same time in separate workers and shared one temp directory, so the check saw
    another file's job scratch directory while it was still in use. `test/setup/tmpdir.ts` (a vitest
    `setupFiles` entry) now gives each test file its own temp directory. The assertion is unchanged and
    still catches a scratch directory this load leaves behind.
- New tests:
  - `link()` over 120,000 rows (`packages/linker/src/link.test.ts`). It fails on the old code with "RangeError: Maximum call stack size exceeded" and passes with the fix.
  - OpenSSF placeholders, 4 cases (`packages/parsers/test/osv-malicious-placeholder.test.ts`).
  - E2B change-item over the limit is skipped and `skipped.json` written; a 13 MB item parses (`e2b/jobs/src/load-shapes.test.ts`).
  - Source-health states, including run/job ordering, paused, carried source and counts (`packages/core/src/source-health.test.ts`).
  - Live/coming copy (`apps/web/test/source-counts.test.ts`, `home.test.tsx`).
  - GitHub stop reason names the host (`packages/core/src/github-budget.test.ts`).
- **CWE end to end on the real file:**
  - The new 64 KB window finds 5.1.
  - Parsing `cwec_v5.1.xml` gives 957 records: 985 Weakness elements minus 28 Deprecated (`$E/cwe-parse-result.txt`, script `$E/scripts/cwe-parse.ts`).
- **Health rule over today's data:** read-only D1 reads of the two health queries, bound to 2026-05-31 (200 days back), evaluated at 2026-12-17T08:00Z with `$E/scripts/health-report.ts`. KV overrides were not read; an empty map was used.

  | Env        | Live | Behind                | Failing | Coming |
  | ---------- | ---- | --------------------- | ------- | ------ |
  | Production | 28   | 1 (nvd, 6.8 h vs 6 h) | 8       | 18     |
  | Staging    | 25   | 0                     | 12      | 18     |
  - Production failing: cwe, red-hat, cisa-kev, metasploit, nuclei-templates, poc-in-github, openssf-malicious-packages, ubuntu (`$E/health2-ti_control.txt`).
  - Staging failing: ubuntu, red-hat, cwe, plus nine git sources stopped by `github-budget` (`$E/health2-ti_control_staging.txt`).
- **Preview against staging:** `pnpm preview` uploaded this branch's API to
  `https://broken-feeds-ti-api-staging.<subdomain>.workers.dev`. `GET /v1/sources` returned 200
  (`$E/preview-sources.json`, `$E/preview.log`), with real KV overrides applied:

  | Live | Failing | Not built | Off | Paused |
  | ---- | ------- | --------- | --- | ------ |
  | 25   | 12      | 10        | 8   | 0      |

  This matches the offline rule above. Example: `nuclei-templates` is `failing` (its last run hit the staging
  GitHub stop), with `freshnessTargetHours: 6`.
- **Workers-runtime tests** (`*.workers.test.ts`, including the watchdog) were **not run**: they need Miniflare, which is not allowed on this Mac. They run in CI and in loop sandboxes.

### Test changes (each on its own line)

- `packages/parsers/test/sources-cve-nvd.test.ts`: the expected CWE pull config now includes `bytes: 65_536`. It asserts the config; the change follows the R5 fix.
- `apps/web/test/footer.test.tsx`: expects the new footer copy, plus a new assertion that no `\d+ public sources` remains.
- `apps/web/test/home.test.tsx`: loader data gains `sources: null`; hero copy is "Updated every 3 hours from public sources" when there is no health. Adds a test for the computed count.
- `apps/web/test/docs-all.test.tsx`, `docs-mcp.test.tsx`, `privacy.test.tsx`: `<Footer sourceCount={1} />` → `<Footer />` (the prop was removed; type fix only).
- `vitest.config.ts`: adds `setupFiles: ['./test/setup/tmpdir.ts']`, a per-test-file temp directory (see Testing). Test isolation only; no gate or threshold changed.
- No assertion was loosened and no threshold or gate was changed.

## Measured numbers (before the fix; production unless noted)

| Source            | Rows now                                | Upstream total                                                               | Freshness lag (08:00Z 17 Dec) | Command / file                           |
| ----------------- | --------------------------------------- | ---------------------------------------------------------------------------- | ----------------------------- | ---------------------------------------- |
| Ubuntu            | 11,649 advisories (staging 2,736)       | `modified_id.csv` 80,662 lines; cursor 49,975 changes behind                 | 445.6 h                       | `m-adv.json`, `ubuntu-modified.csv`      |
| Red Hat           | 33,320 advisories (staging 31,176)      | `changes.csv` 82,761 lines                                                   | 10.9 h (staging 121.9 h)      | `m-adv*.json`, `redhat-changes.csv`      |
| OpenSSF malicious | 226,085 advisories, newest 7 Dec        | 242,695 `osv/malicious` JSON at `e8b373c`, 364 withdrawn, 288 commits behind | 230.0 h                       | `ossf-upstream.txt`, `ossf-compare.json` |
| CWE               | 0 techniques                            | 957 non-deprecated weaknesses in v5.1                                        | never                         | `m-tech.json`, `cwe-parse-result.txt`    |
| Nuclei            | 2,791 detection signals (staging 2,780) | 5,074 CVE templates / 5,069 distinct CVEs at `8433345`                       | 10.9 h                        | `m-sig*.json`, `nuclei-upstream.txt`     |
| JVN               | 3,943 advisories (both envs)            | RSS update feed, not a full mirror                                           | live (target 48 h)            | `m-adv*.json`                            |

- **Nuclei gap:** 2,278 CVEs have templates but no signal. The cause is **not verified**: possibly signals are kept only for CVEs already in the index.
- **Red Hat size sample:** n=60 (seed 17) returned sizes for only 14 documents, so it is not used for any claim.

**Post-fix numbers on staging are not measured yet.** Measuring them needs:

1. Merge to `main` (staging deploys after CI).
2. A person rebuilds the E2B template (`build-template.mjs`), because the R2 and R3 fixes run inside the E2B job.
3. At least one 3-hourly cycle.

`pnpm preview` uploads only the API and gets no cron or queue events, so it cannot show cursors moving. Once those three steps are done, re-run the queries above.

## R8 (production dead-letters)

**Cause:** Worker out of memory, from Red Hat's in-Worker change-list step. Evidence:

- `npx wrangler tail ti-collector --format json`, 07:2x–09:12 UTC (`$E/tail-collector.jsonl`), covering the 09:00 cron:
  - 11 `ti-jobs` invocations ended `exceededMemory` with no exception. A memory kill skips the step's own error
    handling, so the dead-letter row stores "none".
  - 7 of them were Red Hat attempts. Each logged 42 fetches from `security.access.redhat.com`: 46.1 MiB of 2026
    VEX files, 1.2–5 MiB each.
  - The others logged no Red Hat fetch. They ran in the same isolate, and Workers memory is per isolate, so they
    died with it.
  - After Red Hat dead-lettered at 09:01:48, every other batch ended `ok`, including cisa-kev, metasploit,
    nuclei-templates, poc-in-github, hibp and sec-edgar.
- `ti_control` runs from 09:00 (`$E/r8-0900.json`): only red-hat is `dead-lettered after 6 attempts: none`.
- Runs since 16 Dec 18:00 (`$E/r8-runs.json`): the same failure at 00:01, 03:01 and 06:01, hitting whichever
  sources shared the isolate.

**Why it started 17 Dec:** Red Hat's change list moved onto large 2026 VEX files. A light step takes up to 40
items (`MAX_ITEMS_PER_STEP`), each up to 5 MiB (`MAX_BODY_BYTES`), with no limit on the total. It keeps all of
them as text, copies them into the receipt and parses them, so one step can hold about 200 MiB of bodies against
a 128 MB isolate.

**Fix:**

- `mapUntilTooLarge` (`packages/patterns/src/util.ts`) runs requests in chunks of 6.
- It stops starting new chunks once the bodies pass `STEP_BODY_BUDGET` = 8 MiB. Worst case is 8 MiB plus one
  chunk of 6 × 5 MiB.
- At least one chunk always runs, so every step makes progress.
- Change-list sets `more` when a step stops short, and the next step resumes after the last item taken.
- Git already advances its cursor by the number of files done.

**Tests:** `packages/patterns/test/step-budget.test.ts`, 4 tests:

- budget stop;
- first chunk always runs;
- too-large index unchanged;
- a change-list step of 2 MiB items takes 6 and resumes at the 7th.

Two of them fail on the old code: it takes all 20 items. All pass with the fix.

**Not verified:**

- Production behaviour after the fix. It needs a production deploy (owner).
- Whether 46 MiB of bodies alone would pass 128 MB. The tail shows only the outcome, not a heap profile.
- The bound is not strict. The budget is checked between chunks, so a step can hold just under 8 MiB plus one
  chunk of 6 × 5 MiB. Before the fix the worst case was 40 × 5 MiB. Red Hat's 1–5 MiB files now stop after the
  first chunk, about 10 MiB.
- Sizing each chunk from the remaining budget would tighten the bound further. It would also run nearly every
  git and change-list step one request at a time, so it was not done here.

## Reviews

The loop's stages were run by hand, because `gloop run` needs a `claude` CLI that this Mac doesn't have.

| Review                  | Over                 | Findings                                                                          | Outcome                                                                                                                         |
| ----------------------- | -------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Security                | `ef03228`            | 3 non-blocking                                                                    | All fixed in `6d53a4c`                                                                                                          |
| Code                    | `ef03228`            | 8 non-blocking                                                                    | 7 fixed; nav badge kept on purpose (it is the size of the /sources list)                                                        |
| Fresh-context re-review | `6d53a4c`            | 4 non-blocking, 0 blocking                                                        | Paused carried-source reason and "Not ingested" for paused fixed; 60 s degraded cache and public `paused` signal kept, see Risk |
| R8 fix review           | per-step body budget | 0 blocking; bound not strict, git measured UTF-16 length, missing git budget test | Git now measures bytes; bound and git test gap recorded under R8 "Not verified"                                                 |

## Risk

- **Sensitive path:** `packages/sources/src/sources/cwe.ts` (version window 4 KB → 64 KB). Needs a human reviewer.
- **E2B memory:** the per-document limit is now 32 MiB, with up to 8 fetches in flight. The worst case is about 256 MiB of bodies plus parse copies. The real Red Hat files are 10.7–13 MB, and the sandbox template has far more memory, but this was not load-tested.
- **Health query cost:** `jobs` has no `source_id` index and neither table is pruned. The reads are bounded to 200 days, and `/v1/sources` is cached (`SOURCES_TTL`). A `jobs(source_id, created_at)` index would need a migration, which is a sensitive path, so it is proposed to the owner rather than added here.
- **Public API:** `/v1/sources` adds `health` and `freshnessTargetHours` only. Error text is not exposed.
  - `paused` is a new public signal: it says the operator switched a source off. That is kept on purpose; the
    reason stays on `/ops`.
  - If the KV settings read fails, the response without health is cached like any other for `SOURCES_TTL` (60 s).
    The homepage then names no number for at most a minute. `apps/api/src/lib/cache.ts` is shared, so it was
    left unchanged.
- **Copy:** third person, no "we/I/us", no "best". Tested in `source-counts.test.ts`.

## How to revert

`git revert` the PR's commits. No migration, no new binding, no new secret. A revert restores:

- the 10 MiB E2B limit (an E2B template rebuild is then needed to take effect);
- the 4 KB CWE window;
- the hard-coded copy.

## Needs the owner

1. Approve the `cwe.ts` sensitive-path change.
2. After merge, rebuild the E2B template (`build-template.mjs`). The Ubuntu and Red Hat fixes run there.
3. Deploy production from a tag: production still runs the 30 Nov build (no #80, no migration 0003).
4. GitHub guard (staging, and production once #80 ships):
   - (a) send the token on raw.githubusercontent.com requests. A test pins "token to api.github.com only", so this is a policy call.
   - (b) scope the day-long stop to the host that answered.
5. Check that OPS_EMAIL watchdog mail is configured in production. Not verified: the collector secrets list E2B_API_KEY, GITHUB_TOKEN and JOB_HMAC_SECRET; the email vars come from `TI_OPS_EMAIL` at deploy time.
6. Optional migration: a `jobs(source_id, created_at)` index.
7. Build the nine not-built sources: CPE dictionary, Oracle, CERT-In, Shadowserver, MIT AI Risk, UK ICO, state AGs, CSIS, UMD CISSM. EPSS is lane B. Until then each shows "Not built yet" and is counted as "coming".
