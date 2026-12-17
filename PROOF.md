# PROOF — github-guard-host

The owner approved this on 17 Dec 2026, after the broken-feeds investigation (PR #87, root cause R6):

- A GitHub 403/429 now stops only the host that answered, and the stop reason names that host.
- Raw-file requests (`raw.githubusercontent.com`) carry the GitHub token, as `api.github.com` requests already
  did.

Spec: `SPEC.md`. Branch `feat/github-guard-host`, base `main` `1caa4a7`.

**Sensitive path:** `packages/db/migrations/control/0004_github_host_stop.sql`, a new migration that adds one
table. The owner approved it on 17 Dec 2026. Staging applies it on merge. No applied migration is edited.

**Migration numbering (checked 17 Dec 2026):** D1 records applied migrations per database, by file name.

| Database (staging)   | Folder                            | Applied (`SELECT id, name, applied_at FROM d1_migrations`)                       | Evidence                         |
| -------------------- | --------------------------------- | -------------------------------------------------------------------------------- | -------------------------------- |
| `ti_control_staging` | `packages/db/migrations/control/` | 0001_init, 0002_run_alerts, 0003_github_budget                                   | `$E/mig-ti_control_staging.json` |
| `ti_vulns_staging`   | `packages/db/migrations/vulns/`   | 0001–0003, and `0004_epss_vulnrichment.sql` (17 Dec 07:57, from the EPSS branch) | `$E/mig-ti_vulns_staging.json`   |

- The EPSS migration is `packages/db/migrations/vulns/0004_epss_vulnrichment.sql`, applied to the vulns
  database. This one is `packages/db/migrations/control/0004_github_host_stop.sql`, for the control database.
- The next free number in `control/` is 0004: no other branch on GitHub, and no local loop, adds a control
  migration.
- Every tool reads migrations per folder: `wrangler d1 migrations apply` with each database's
  `migrations_dir`, `scripts/deploy.mjs`, and the Workers test pools (`test/workers-project.mts`,
  `apps/collector/vitest.workers.mts`).
- So the two never clash, and they can land in either order. The file name is unchanged.
- Production has applied control 0001–0002 and vulns 0001–0003 (`$E/mig-ti_control.json`,
  `$E/mig-ti_vulns.json`).

Evidence lives outside the repo, in the session scratch folder `gh/` (called `$E`). Every staging number comes
from a read-only `npx wrangler d1 execute ti_control_staging --remote --json --command "SELECT …"`; the output
file is named next to each number.

## What changed

**Per-host stops** (`packages/core/src/github-budget.ts`):

- New table `github_host_stop (host PRIMARY KEY, until, reason, at)`, migration 0004.
- `reserveGithub(db, now, host)` refuses only while that host has an active stop.
- `recordGithubResponse(…, host)` stops only that host, and the reason reads `status 429 from
  raw.githubusercontent.com`.
- A host's stop is still only ever extended, never shortened.
- **The hourly cap is now 4,000 requests (was 1,000), owner decision of 17 Dec 2026.** It stays one total
  across every host.
- **GitHub's own budget still stops us.** When `X-RateLimit-Remaining` drops below 20% of `X-RateLimit-Limit`
  (`GITHUB_STOP_AT_REMAINING`), requests stop until `X-RateLimit-Reset`, as before. This stop now covers
  **every** GitHub host, stored under the host key `*`. The token's budget is shared by every host it is sent
  to, and raw requests now carry it. 403/429, secondary-limit and Retry-After stops stay per host.
- `github_stop` (0003) is no longer read or written. It stays, so that reverting the code still works.

**`docs/fix-commits.md`** (shared with the fix-commits lane): rule 4 said the fix-commit fetcher uses "the same
limits" as this guard, so it now reads 4,000 an hour across hosts, with every host stopped at 20% remaining.
Rule 5 now stops the host that answered.

**`packages/patterns/src/http.ts`:**

- The per-process stop is a map keyed by host.
- Errors name the host.
- Any request whose start URL is on `https://raw.githubusercontent.com` carries the `github` credential when one
  is configured.
- The existing rules still apply: the credential goes to the start URL's own origin only, and is dropped on a
  cross-origin redirect.
- This covers the git pattern's file downloads and the heavy-pattern checks that read raw files (Metasploit,
  MITRE ATT&CK, MITRE ATLAS). No source file changed.

**Ops:**

- `githubUsage` returns `stops` (every active host stop). `stop` is kept and holds the stop that ends last.
- The watchdog reports one "GitHub stop" finding per host, naming the host.
- /ops lists every stop.

**Not changed:**

- The E2B jobs' downloads: they run outside the guard and carry no token.
- The cap, the in-flight limit and the midnight rule.

### Why the token now goes to raw.githubusercontent.com (a deliberate behaviour change)

`packages/patterns/test/git.test.ts` used to assert "the token goes to api.github.com only". Raw downloads
without a token count against the unauthenticated per-IP limit of Cloudflare's shared egress. On staging that
gave a 429 on 7 days (see below), and each one stopped every git source until midnight. The owner chose to
send the token, so the assertion now says:

- every request in that test goes to `api.github.com` or `raw.githubusercontent.com`, and every one carries the
  token;
- at least one is a raw download.

A new test pins where the token must not go: `example.test`, a cross-origin redirect target, and any request
when no token is configured. The log check is unchanged: the token never appears in logs or receipts.

## Measured (staging `ti_control_staging`)

**PR #80 reached staging on 2026-12-05 at 12:00 UTC.**

- That is the first `github_budget` hour (`$E/m1.json`).
- Staging has made 30,185 GitHub requests since.
- Its single stop row reads `status 429`, set 2026-12-17T00:00:26 until 18 Dec 00:00 (`$E/m2.json`).

**Runs the old guard blocked since then:** 150 runs failed with `github-budget` (`$E/blocked.json`; classified
in `$E/blocked-classified.txt`).

| Cause                                              | Runs | Sources                                                                                                                                  |
| -------------------------------------------------- | ---- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Got the 429 itself                                 | 7    | cve-list, on 9, 10, 11, 14, 15, 16 and 17 Dec                                                                                            |
| Refused by the day-long stop that followed         | 131  | cve-list 17; github-advisory-db, metasploit, nuclei-templates, openssf-malicious-packages, poc-in-github 22 each; trickest-cve 2; vcdb 2 |
| Refused by the 1,000-an-hour cap, no stop that day | 12   | cve-list                                                                                                                                 |

- By source (`$E/b1.json`, all runs since 5 Dec 12:00 in brackets):

  | Source                     | Blocked    |
  | -------------------------- | ---------- |
  | cve-list                   | 36 (of 97) |
  | github-advisory-db         | 22 (of 97) |
  | metasploit                 | 22 (of 97) |
  | nuclei-templates           | 22 (of 97) |
  | openssf-malicious-packages | 22 (of 97) |
  | poc-in-github              | 22 (of 97) |
  | trickest-cve               | 2 (of 12)  |
  | vcdb                       | 2 (of 12)  |

- Twelve hours reached the 1,000 cap while the API token still had 4,489–4,906 of 5,000 left (`$E/b4.json`).
  The cap counts raw downloads too. It is left unchanged; that is a separate decision for the owner.

**Which host answered the 429s is not proven.**

- The old reason does not record the host.
- In every case the request came from cve-list, which downloads many raw files per step.
- `api.github.com` reported 4,975 of 5,000 left in the hour of the 17 Dec stop.
- So raw.githubusercontent.com is likely. The new reason names the host, so the next stop will settle it.

**Replay: what per-host stops would have let through** (`$E/replay.mjs` over `blocked.json` and `status.json`,
output `$E/replay.txt`).

- Assumes the 429 came from raw.
- A blocked run gets through when it needs only `api.github.com`: its commits check and compare, then either
  nothing new or a hand-off to E2B.
- A run that downloads files in the Worker needs raw. Metasploit's check is itself a raw HEAD, so it always
  needs raw.
- Each source's share comes from its own unblocked runs over the same period:

  | Source                     | Blocked after a stop | Needed only api | Expected through |
  | -------------------------- | -------------------- | --------------- | ---------------- |
  | nuclei-templates           | 22                   | 100%            | 22.0             |
  | poc-in-github              | 22                   | 55%             | 12.0             |
  | openssf-malicious-packages | 22                   | 32%             | 6.9              |
  | github-advisory-db         | 22                   | 27%             | 5.9              |
  | cve-list                   | 17                   | 33%             | 5.6              |
  | vcdb                       | 2                    | 90%             | 1.8              |
  | trickest-cve               | 2                    | 50%             | 1.0              |
  | metasploit                 | 22                   | 0%              | 0                |
  | **Total**                  | **131**              |                 | **≈ 55**         |

- Per-host stops alone would therefore have saved about 55 of the 131 refused runs.
- The rest need raw files on the stopped day. The token on raw is what should remove the per-IP 429 itself.
  That can only be measured once this runs on staging.

**Replay through the new code:** the unit tests replay the 17 Dec case.

- `packages/patterns/test/github-guard.test.ts` › "a 429 from raw.githubusercontent.com does not stop
  api.github.com": after a raw 429, an `api.github.com` request is still sent, in the same process and in a
  fresh one through the shared guard. A raw request stays refused.
- `packages/core/src/github-budget.test.ts` › "a 429 from raw.githubusercontent.com stops raw only;
  api.github.com keeps reserving" checks the same rule on the guard's SQL.
- `packages/db/test/github-budget.workers.test.ts` checks it on real D1 (Workers pool, `make ci`).
- The new and changed tests fail on `main`'s code: 12 failed when this branch's tests ran against
  `main`'s `http.ts` and `github-budget.ts`, and all of them pass on this branch.

## Testing

- `pnpm build` (laptop), rebased on PR #87 (`feat/broken-feeds`, itself on `main` `c1c10f7` after #89 and #86): 2,189 passed, 3 skipped, 0 failed.
- Witness CI (`make ci`) builds this PR. Before the rebase, `make ci` also ran in an E2B `ti-loop-runner` sandbox
  and all 6 steps passed (see "CI" below).

### Test changes (each on its own line)

- `packages/patterns/test/git.test.ts`: the "token goes to api.github.com only" assertion becomes "api.github.com and raw.githubusercontent.com both carry it". Deliberate behaviour change, owner decision, reason above.
- `packages/patterns/test/github-guard.test.ts`: "a 403 stops GitHub" now expects the stop on the host that answered (its refusals use the same host) and a new assertion that raw.githubusercontent.com is still sent; the in-memory guard keeps stops per host. Two tests added.
- `packages/core/src/github-budget.test.ts`: the fake D1 keeps stops per host. Every existing assertion now passes a host, and reasons end in "from <host>". The cap test reserves over two hosts and checks that both are refused at the cap. Three tests added: raw-only stop, `githubHostOf`, host in the reason.
- **Cap 1,000 → 4,000 (owner decision), deliberate:**
  - `github-budget.test.ts`: the constants test expects `[4000, 2, 0.2]`; the cap test is now "refuses the 4,001st reservation" and counts 4,000; usage reports `hourlyCap: 4000`.
  - `packages/db/test/github-budget.workers.test.ts`: the race test starts at cap − 10 and expects exactly 10 more, and pins the cap at 4,000.
  - `apps/collector/test/watchdog.workers.test.ts`: the capped hour holds 4,000 requests (4,005 today) instead of 1,000.
- **Low remaining budget stops every host, deliberate:**
  - `github-budget.test.ts` "stops until X-RateLimit-Reset" adds: raw is refused too, the stop row is `*`, its reason says every host, and both hosts open at the reset.
  - "Never shortens an active stop" now uses a shorter Retry-After stop on the same host, since the low-remaining stop is stored under `*`; it also checks the `*` stop.
  - `github-budget.workers.test.ts` gets the same Retry-After change, plus a new real-D1 test that a low budget stops both hosts until the reset.
  - `packages/patterns/test/github-guard.test.ts` "stops after X-RateLimit-Remaining 900 of 5000" adds that raw is refused in the same process and both hosts open at the reset.
- These cap and low-budget assertions fail on the previous commit's code: 6 tests failed when the new tests ran against `92f4b15`'s `github-budget.ts` and `http.ts`.
- `packages/db/test/github-budget.workers.test.ts`: the stop test uses `github_host_stop`, and adds that another host still reserves. "Keeps one stop row" becomes "one row per host" (a duplicate host insert is rejected). Usage includes `stops`.
- `apps/collector/test/watchdog.workers.test.ts`, `apps/collector/test/helpers.ts`: insert and clear `github_host_stop`; the finding must name the host.
- `packages/db/src/tables.test.ts`, `test/db-tables.test.ts`: the table count goes up by one (45 to 46 on `main` after #89, which added four tables), and `github_host_stop` gets rule `none`. These change with every new table.
- No assertion was loosened. Each changed test still checks the same refusal, now for the host that answered, and adds a check that the other host stays open.

## CI

**Run 2, after the cap and low-budget change:** commit `5383b4b`, same sandbox template and runner, console
`$E/ci-run-2/console.txt`.

- **All 6 steps passed**, exit 0. The sandbox was killed after 215 s.
- test: 162 files, 2,064 passed, 2 skipped.
- test-workers: 62 files, 1,173 passed, one more than run 1: the new real-D1 low-budget test.
- The commit after it only changes PROOF and SPEC.

Run 1 (before the cap change):

`make ci` ran in an E2B `ti-loop-runner` sandbox on Linux, Node 22.23.3, at commit `272d141` (the code; the
later commit only adds this PROOF and SPEC). Runner: `$E/e2b/ci-run.mjs`; console: `$E/ci-run-1/console.txt`;
step logs: `$E/ci-run-1/evidence.tgz`.

- `main` has no Makefile yet, so the run took PR #85's `Makefile` and `scripts/ci/run.sh` (at `546edfb`), as PR
  #85's own loop did on `main`.
- No secret entered the sandbox: the repo is public and was cloned over HTTPS. The sandbox was killed after
  195 s.
- **All 6 steps passed**, exit 0:

  | Step         | Result                                                                                                                     |
  | ------------ | -------------------------------------------------------------------------------------------------------------------------- |
  | node         | pass                                                                                                                       |
  | lint         | pass                                                                                                                       |
  | no-fetch     | pass                                                                                                                       |
  | typecheck    | pass                                                                                                                       |
  | test         | 162 files, 2,064 passed, 2 skipped                                                                                         |
  | test-workers | 62 files, 1,172 passed, including `packages/db/test/github-budget.workers.test.ts` on migration 0004 and the watchdog test |

## Risk

- **Token on raw.githubusercontent.com:**
  - It goes only to `https://raw.githubusercontent.com` itself: an exact origin match, and never after a
    cross-origin redirect.
  - The token is never logged and never written to a receipt (tested).
  - raw.githubusercontent.com is operated by GitHub.
  - Raw downloads may now count against the token's 5,000-an-hour budget, which is not documented for public
    repositories. Staging used at most 1,000 an hour (the old cap), and the API stayed above 4,489 of 5,000.
- **Cap 4,000:** up to 4,000 GitHub requests an hour across hosts. GitHub's own limit is the backstop: below
  20% remaining (1,000 of 5,000), every GitHub host stops until the reset. Only `api.github.com` sends
  `X-RateLimit-*` headers, so the backstop reads the token's budget from API responses. Raw responses don't
  report it, so a raw-only burst is limited by our cap and by raw's own 403/429.
- **Per-host stops:**
  - A 403/429 on one host no longer stops the others. Each host still stops itself on its own 403/429,
    secondary-limit message or Retry-After, and a low token budget stops them all.
  - The hourly cap still covers every host together.
  - Rows are keyed by the GitHub host a request or redirect reached. Only GitHub hosts, at most a handful;
    `githubUsage` reads at most 20.
- **Migration 0004:** adds one table. Reverting the code leaves the table unused, and the old `github_stop`
  table is still there.
- **Not verified:**
  - Which host answered the past 429s.
  - Whether GitHub's raw host accepts the token for higher limits on public repositories. GitHub documents
    tokens on raw for private repositories; the effect on public-repo limits will show on staging after
    merge.

## How to revert

`git revert` the PR's commits. Migration 0004 stays applied; its table is then simply unused. The old code reads
and writes `github_stop` again: clear its row if it holds a stale stop.

## Merge order

This branch is rebased on PR #87 (`feat/broken-feeds`): merge #87 first, then this PR. The conflicts in
`packages/core/src/github-budget.ts` and `packages/patterns/src/http.ts` were resolved to this PR's design (per-host
`reserve`/`record`, `githubHostOf`; #87's `hostOf` helper in `http.ts` is gone because the host now comes from
`githubBefore`). In `github-budget.test.ts` both sides are kept: #87's "githubStopFor host" test and this PR's
`githubHostOf` tests.
