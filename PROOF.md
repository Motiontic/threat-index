# PROOF — github-guard-host

The owner approved this on 17 Dec 2026, after the broken-feeds investigation (PR #87, root cause R6):

- A GitHub 403/429 now stops only the host that answered, and the stop reason names that host.
- Raw-file requests (`raw.githubusercontent.com`) carry the GitHub token, as `api.github.com` requests already
  did.

Spec: `SPEC.md`. Branch `feat/github-guard-host`, base `main` `1caa4a7`.

**Sensitive path:** `packages/db/migrations/control/0004_github_host_stop.sql`, a new migration that adds one
table. It needs the owner's approval. Staging applies it on merge. No applied migration is edited.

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
- The hourly cap (1,000 requests) stays one total across every host.
- `github_stop` (0003) is no longer read or written. It stays, so that reverting the code still works.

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

- `pnpm build` (laptop): 2,063 passed, 2 skipped, **1 failed** (`$E/pnpm-build.log`).
  - The failure is `e2b/jobs/src/launch.test.ts` › "a real out-of-memory abort …".
  - It also fails on `main` `1caa4a7` on this Mac (PR #87's PROOF; PR #85 fixes it).
  - It passes on Linux in E2B.
- `make ci` in an E2B `ti-loop-runner` sandbox: all 6 steps pass (see "CI" below).

### Test changes (each on its own line)

- `packages/patterns/test/git.test.ts`: the "token goes to api.github.com only" assertion becomes "api.github.com and raw.githubusercontent.com both carry it". Deliberate behaviour change, owner decision, reason above.
- `packages/patterns/test/github-guard.test.ts`: "a 403 stops GitHub" now expects the stop on the host that answered (its refusals use the same host) and a new assertion that raw.githubusercontent.com is still sent; the in-memory guard keeps stops per host. Two tests added.
- `packages/core/src/github-budget.test.ts`: the fake D1 keeps stops per host. Every existing assertion now passes a host, and reasons end in "from <host>". The cap test reserves over two hosts and checks that both are refused at 1,000. Three tests added: raw-only stop, `githubHostOf`, host in the reason.
- `packages/db/test/github-budget.workers.test.ts`: the stop test uses `github_host_stop`, and adds that another host still reserves. "Keeps one stop row" becomes "one row per host" (a duplicate host insert is rejected). Usage includes `stops`.
- `apps/collector/test/watchdog.workers.test.ts`, `apps/collector/test/helpers.ts`: insert and clear `github_host_stop`; the finding must name the host.
- `packages/db/src/tables.test.ts`, `test/db-tables.test.ts`: the table count goes from 41 to 42, and `github_host_stop` gets rule `none`. These change with every new table.
- No assertion was loosened. Each changed test still checks the same refusal, now for the host that answered, and adds a check that the other host stays open.

## CI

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
  - Raw downloads now count against the token's 5,000-an-hour budget. Staging used at most 1,000 an hour
    (our own cap), and the API stayed above 4,489 of 5,000.
- **Per-host stops:**
  - A stop on one host no longer protects the others. GitHub's limits are reported per response, so each host
    still stops itself on its own 403/429, secondary-limit message or low remaining.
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

PR #87 changes `githubStopFor` in the same files (a host argument and a "from <host>" reason). This PR uses the
same signature and reason format. Merge #87 first, then rebase this branch; the conflicts are in
`packages/core/src/github-budget.ts`, `github-budget.test.ts` and `packages/patterns/src/http.ts`.
