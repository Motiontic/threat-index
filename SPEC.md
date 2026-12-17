# broken-feeds: one root-cause pass over the failing sources, honest source health, honest homepage count

Spec written 2026-12-17 against `main` at `1caa4a7`. Loop: `broken-feeds`, branch `feat/broken-feeds`. Lane C.

## Context

On 16–17 Dec 2026 mti.motiontic.com/sources showed 55 sources, of which about 30 bring data in. Six "On" sources
were stuck or failing (Nuclei templates, Ubuntu, Red Hat, JVN, CWE, OpenSSF malicious packages), nine sat at
"On · Never" (CPE dictionary, Oracle, CERT-In, Shadowserver, MIT AI Risk, UK ICO, state AG portals, CSIS, UMD
CISSM), and the homepage said "55 public sources". Nothing told the owner.

## Root causes (verified 2026-12-17 from read-only D1 queries on `ti_control` / `ti_control_staging`, and upstream)

| # | Fault | Evidence | Sources hit |
|---|---|---|---|
| R1 | A run that hands work to E2B ends `heavy` and is never counted as a success. `/v1/sources` counts only `ok`/`unchanged` runs, so a source whose E2B jobs complete every 3 h still shows "last success 25 Nov" or "Never". `/ops` and the watchdog count the hand-off itself as success, which is wrong the other way (a hand-off is not data). | prod `jobs`: nuclei-templates 104 completed first-loads, red-hat 30 completed big-files, jvn 23 completed first-loads, yet `/sources` shows 25 Nov / Never / Never. | Nuclei, JVN, Red Hat (display), Metasploit, GHSA |
| R2 | `link()` builds its result with `rows.push(...array)`. A 5,000-record Ubuntu batch in the E2B job gives ~275,000 package rows (25-record sample: mean 55 `affected` per record), over V8's argument limit (~110k), so every Ubuntu job throws "Maximum call stack size exceeded". | prod `jobs`: 140 Ubuntu failures with that error from 28 Nov 21:01 to 17 Dec 06:01; the cursor has not moved since 24 Nov (49,975 changes behind). | Ubuntu |
| R3 | An E2B change-list job whose every document is over 10 MiB throws "every document was over the size limit"; the cursor never moves, so the same documents fail every run. Red Hat kernel VEX files are 10.7–13.0 MB. | prod: 69 failures 4–15 Dec; staging: 54 failures to 17 Dec, cursor stuck at 2026-12-11T17:38:18. Next five docs after the staging cursor are 10.7–13.0 MB (HEAD). | Red Hat |
| R4 | Since 7 Dec upstream commits `MAL-0000-*` placeholder files with no `id` at all. The parser throws on a missing id before its placeholder filter runs; a commit made only of placeholders fails every item, the step fails permanently and the cursor never moves. | prod and staging cursor stuck at `5266c4b` (7 Dec 18:01); the next commit `a0f7bf4` adds only `MAL-0000-*.json` files with no `id`. | OpenSSF malicious packages |
| R5 | CWE's version check reads the first 4 KB of `downloads.html`; "CWE List Version 5.1" sits at byte 10,702. Every run since 24 Nov failed "version not found". | 182 prod failures; page saved and checked. | CWE |
| R6 | The GitHub guard from PR #80 (staging only; production runs the 30 Nov build and has no guard tables) stops every GitHub request until UTC midnight on a 403/429 from any GitHub host. Raw-file fetches (`raw.githubusercontent.com`) go out unauthenticated from Cloudflare's shared egress, and one 429 at 00:00:26 on 17 Dec stopped all ten git sources for the day while the API still had 4,975 of 5,000 requests. The stop reason does not say which host answered. | staging `github_stop`: `status 429` at 00:00:26; `github_budget` hour 00: 23 requests, remaining 4,975/5,000; staging git sources failing with `github-budget` most days since 8 Dec. | all git sources on staging (and on production once #80 is deployed) |
| R7 | Sources with no pull config are shown "On" (the licence status), with "Never" as last success. | registry: 10 sources with licence on/ask and no `pull`. | the nine above + EPSS (lane B) |
| R8 | Production only, since 17 Dec 00:01: whole queue batches (5 messages) dead-letter with no error stored (`dead-lettered after 6 attempts: none`), across unrelated sources in the same batch. | `wrangler tail ti-collector` on the 09:00 run: every Red Hat attempt fetched 42 VEX files (46.1 MiB) in the Worker and ended `exceededMemory`. Invocations sharing its isolate died with it. A light step fetches up to 40 items of up to 5 MiB with no total limit. | red-hat, plus whatever shared its isolate (cisa-kev, metasploit, nuclei, poc-in-github, hibp, …) |

## What changes

1. **R1, source health (one rule everywhere).** `packages/core/src/source-health.ts`: states `live`, `behind`,
   `failing`, `not-built`, `off`, `paused` (an operator KV override on a licence that allows ingest; neither live
   nor "coming"). A successful sync is a run ending `ok`/`unchanged` **or** a completed `first-load`/`big-file`
   job. The newer of the latest run and the latest load job decides failing (a `heavy` run is judged by its job).
   Both reads look back 200 days (`runs` and `jobs` are never pruned). Freshness target per
   source: 6 h for 3-hourly sources (upstreams that change several times an hour or day; one missed run), two
   cycles otherwise. `UPSTREAM_CHANGES` records how often each listed upstream changes. CISA Vulnrichment shares
   CVE List's health (it is read from CVE List records). Used by `/v1/sources`, `/ops` and the watchdog.
2. **R2.** `link()` appends with a loop, no spread.
3. **R3.** The E2B per-document limit goes from 10 MiB to 32 MiB; documents still over it are skipped and written
   to `jobs/<id>/skipped.json` (count + refs) instead of failing the job, so the cursor moves. The daily watchdog
   lists every load job of the last day that wrote one.
4. **R4.** `osv-malicious` skips files whose path is a `MAL-0000-*.json` placeholder and that have no `id`.
   Only a placeholder whose parsed document has no `id` is skipped; any other record without an id still fails.
5. **R5.** CWE's version check reads 64 KB (`packages/sources/src/sources/cwe.ts`, sensitive path).
6. **R6.** The stored stop reason names the host that answered (`status 429 from raw.githubusercontent.com`), so
   the next stop is diagnosable. Not changed here, owner decisions: (a) send the GitHub token on raw-file requests
   (a test pins "token to api.github.com only"); (b) scope the day-long stop to the host that answered.
7. **R7.** `/sources` gets a Status column (Live / Behind its target / Failing / Not built yet / Off until written
   OK) and a freshness-target column; "Never" is replaced by "Not built yet" or "Not ingested". The nine sources
   and EPSS read "Not built yet". Wiring them is out of scope for this loop.
8. **Alerts.** The daily watchdog report gains a first group, "Missed freshness target": every source that is
   `failing` or `behind`, with lag, target and reason. The older "Late sources" check counts completed load jobs
   instead of `heavy` runs. `/ops` shows health, reason and lag/target per source,
   failing first.
9. **Honest count.** The homepage hero reads "Updated every 3 hours from N live public sources, M more coming",
   from `/v1/sources` health; with no health it names no number. The footer drops its hard-coded total. `/sources`
   shows the same counts plus how many are behind or failing.
10. **R8.** A Worker step stops starting downloads once its bodies pass 8 MiB (`STEP_BODY_BUDGET` in
    `packages/patterns/src/util.ts`). Requests run in chunks of 6; the rest wait for the next step (changelist and git).

## Out of scope

EPSS and CISA Vulnrichment pipelines (lane B); fix-commits (lane D); CI/deploy (lane A); building the nine
not-built sources; changing the GitHub guard's rules.

## Acceptance

- `pnpm build` clean except failures that also fail on `main` (stated in PROOF.md).
- Unit tests: `link()` over 120,000 rows; OpenSSF placeholder skipped, unknown no-id record still fails, allocated
  record kept; E2B change-item over the limit is skipped on record and a 13 MB item parses; source-health states,
  carried source, counts; home and footer copy has no hard-coded total.
- Run against today's `ti_control`, the health rule gives production 28 live / 1 behind / 8 failing / 18 coming.
- After merge, staging (numbers in PROOF.md): Ubuntu, Red Hat, OpenSSF and CWE cursors move; rows vs upstream
  totals and freshness lag measured per fixed source.
