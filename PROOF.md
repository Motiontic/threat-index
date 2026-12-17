# PROOF — fix-reach (advisory reachability check, guard (b))

The owner approved this on 17 Dec 2026, with a budget of about 8,000 GitHub requests. Spec: `SPEC.md`. Branch
`csakash/advisory-reachability-check-fix`, base `main` `50b42a6`.

A collector job sets `fix_commits.reachable` for advisory `silver` commits: GitHub through the existing GitHub guard,
other hosts over git protocol v2. It records `reach_status`, `reach_method` and `reach_checked_at`, runs in bounded
hourly slices that resume where they stopped, and **never changes a grade or `ADVISORY_GOLD_CLEARED`** (still
`false`; that stays a human decision after a fresh blind sample).

**Sensitive paths (flag for a human reviewer):**

- `packages/db/migrations/advisories/0008_fix_reach.sql`: three new nullable columns and `reach_attempts` (NOT NULL
  DEFAULT 0) on `fix_commits`, and a partial index. No applied migration is edited.
- `packages/db/migrations/control/0005_fix_reach_spend.sql`: one new one-row table.
- `apps/collector/wrangler.jsonc`: a fifth cron, `20 * * * *` (staging inherits it).
- New outbound requests: `api.github.com` (through the guard, with the token) and the git hosts of the 13 non-GitHub
  rows (no credentials).

Migration numbers: no branch on `origin` adds `control/0005*` or `advisories/0008*` (checked 17 Dec 2026, 67
branches). The folders are applied per database, so the two never clash.

## Size of a full run (staging, 17 Dec 2026, read-only `wrangler d1 execute ti_advisories_staging --remote`)

| Host   | Advisory silver rows | Distinct commits (one check each) | Repos |
| ------ | -------------------- | --------------------------------- | ----- |
| GitHub | 7,973                | 7,376                             | 1,797 |
| Other  | 13                   | 13                                | 12    |

- **GitHub requests:** about 7,400 when GitHub takes `HEAD` in a compare (one per commit), plus 2 more for each
  commit that is not found (a few percent: about 7,500–7,800 in all). If GitHub does not take `HEAD`, add one repo
  lookup per repo per tick (about 1,800–2,000): the 8,000 cap then stops the run with roughly 1,000 commits left,
  for the owner to decide on.
- **Time:** 150 GitHub requests an hour, so about 50 hours (2 days) of ticks, fewer when the hour is busy.
- **Other hosts:** 13 commits, 12 repos: at most about 25 requests, done in the first tick.
- `own_record` is 0 on **every** one of these rows today (`fix_refs.cves` is NULL for records stored before 0007).
  So even with `reachable = 1`, no advisory row passes both guards until the records are parsed again. The order
  (`own_record` first) needs no change for that.

## Testing

- `pnpm build` (Biome, check-no-fetch, `tsc`, unit tests) on the laptop: green, 2,213 tests.
- `apps/collector/test/fix-reach.test.ts` (unit, 24 tests), each with a fake GitHub/git server and a fake guard:
  commit on the default branch (one request, reserved and recorded), missing commit (404) vs missing repo, a
  force-pushed-away SHA (GitHub still serves it, compare says `diverged` → `off_default`), GitHub not taking `HEAD`,
  the guard refusing mid-run then the next tick resuming with nothing asked twice and a third tick sending nothing,
  a 403 secondary-limit stop, no token / total cap / pause / busy hour send nothing, the per-tick and total caps,
  a 5xx retried after 7 days, a v2 git host (present and `not our ref`), a v0-only host (`unsupported`, no fetch),
  a 429 host skipped for the tick, a redirect to GitHub refused, pkt-line parsing. After review: a 401 pauses the
  job after one request, an unexpected 4xx ends the tick without marking, an oversize compare is `off_default`,
  `ahead` and an empty repo (409), the 8-minute tick deadline, at most 3 attempts, a v0 server (tip `exists`,
  otherwise `unsupported`, no fetch), a web page instead of a git advertisement, an `info/refs` redirect followed
  by the fetch with every hop counted, 403 and 418 refusals.
- `apps/collector/test/fix-reach.workers.test.ts` (Workers, real D1): the to-do query picks advisory silver only,
  `own_record` first, one check for two rows of the same commit; grades untouched; `fix_reach_spend`,
  `github_budget` and the write meter move; an active `github_host_stop` blocks the request and the row waits; a
  403 writes the stop for every Worker; retry and pause; `EXPLAIN QUERY PLAN` shows the to-do query and the result
  UPDATE use `fix_commits_reach_todo` (no table scan); attempts stop at 3; a 401 sets `paused`.
- `apps/loader/test/fix-commits.workers.test.ts`: a derive that rewrites the row keeps `reachable` and the reach
  columns, and the row stays silver.
- `pnpm preview --migrate` was never run on this branch, so editing the unmerged migration 0008 (adding
  `reach_attempts`) touched no database.
- Witness: deployment `MTI-6`. Attempt 1 (first commit) and attempt 4 (`23dfa99`, all review fixes) green: `make ci`
  with Biome, check-no-fetch, `tsc`, unit tests and Workers tests (65 files, 1,186 tests, the fix-reach D1 and loader
  tests among them); `ti-ci: gate files: same as main`.

## Review

A fresh-context reviewer read the diff (no shared context). Findings and what was done: Three rounds; the third
converged (its one cosmetic note does not apply: PR rows have no grade, so they are never in the index).

| #   | Finding                                                                                                                                                                                           | Done                                                                                                                                                                                                                                                                   |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | High: a 401 (bad token) marked rows `error` and kept spending, about 7,900 of the 8,000 in two days                                                                                               | 401 pauses the job (`fix_reach_spend.paused = 1`) after one request. Tested.                                                                                                                                                                                           |
| 2   | High: the result UPDATE (`WHERE repo AND ref`) scanned the whole table                                                                                                                            | UPDATE repeats the partial index's conditions, so it searches `fix_commits_reach_todo` and touches only advisory silver rows. Query plan tested in Workers.                                                                                                            |
| 3   | Medium: a large compare (many changed files) threw `too-large` and became `error`, re-fetched weekly                                                                                              | At most 256 KB read; a larger answer is `off_default` (only an answer with files gets that big). Tested.                                                                                                                                                               |
| 4   | Medium: `error` rows retried forever                                                                                                                                                              | `reach_attempts` column; at most 3 tries. Tested in unit and Workers.                                                                                                                                                                                                  |
| 5   | Medium: the POST went to the original address after `info/refs` redirected                                                                                                                        | The fetch goes where `info/refs` was served. Tested.                                                                                                                                                                                                                   |
| 6   | Medium: redirect hops not counted against the other-host caps                                                                                                                                     | Every hop is counted. Tested.                                                                                                                                                                                                                                          |
| 7   | Low/medium: a tick killed at wall time loses its unsaved spend                                                                                                                                    | No row is started after 8 minutes, so the tick always ends and saves. Tested.                                                                                                                                                                                          |
| 8   | Low: dumb-HTTP or HTML `info/refs` parsed as pkt-lines; v0 tips compared only for a repo's first row                                                                                              | Requires the git advertisement content type; v0 tips cached per repo. Tested.                                                                                                                                                                                          |
| 10  | (round 2) High: an unexpected 4xx ended the tick unsaved, so one such row would block the job every tick                                                                                          | Any 4xx other than 401/403/404/409/410/422/451 is that row's `error` (counted, 3 tries at most); the tick goes on. Tested.                                                                                                                                             |
| 11  | (round 2) High: the guard stops `api.github.com` for every source until midnight on **any** 403, and a 403 can be one repo's own (blocked, SAML SSO); the unsaved row would do it again every day | The row that got a 403 is saved as `error` with its attempts used up, so it is never asked again; the tick ends. The guard's "any 403 stops the host" rule (docs/fix-commits.md rule 5) is left as it is: changing it is the owner's call. Tested in unit and Workers. |
| 12  | (round 2) Low: a `behind` answer over 256 KB (a huge commit message) would be `off_default`                                                                                                       | Closed, not changed: it fails closed (reachable 0 can only keep a row out of gold).                                                                                                                                                                                    |
| 13  | (round 2) Low: a redirect target that refused was not remembered for the tick                                                                                                                     | The refusing host (after redirects) is added to the tick's refused set, and a cached `info/refs` base on a refused host gets no fetch.                                                                                                                                 |
| 14  | (round 3) Medium-high: a blocked repo's other commits would each cause another daily stop                                                                                                         | A 403 about the repo closes every to-do commit of that repo in one UPDATE. Tested in unit and Workers.                                                                                                                                                                 |
| 15  | (round 3) Low-medium: a rate-limit 403 also closed its row for good                                                                                                                               | The job reads the 403's headers and body as the guard records them: a secondary limit, remaining 0 or Retry-After leaves the row for later. Tested.                                                                                                                    |
| 9   | Low: the partial index is not counted on the loader's write meter                                                                                                                                 | Closed, not changed: it costs a write only when an advisory silver commit is first stored (about 8,000 rows in all); declaring it would charge every `fix_commits` write one unit more. Noted in `schema/advisories.ts`.                                               |

## Risk

- **GitHub ban risk:** every GitHub request goes through `packages/patterns/src/http.ts` with
  `githubGuardFor(DB_CONTROL)`: shared hourly cap, per-host stops on 403/429, a stop on every host at 20% remaining,
  at most 2 in flight, no retry. On top: 150 per tick, none past 3,000 in the hour, 8,000 in all.
- **Reading a change:** the compare answer for a commit off the default branch carries that commit's file list; the
  job reads at most 256 KB of it, uses only `status` and keeps nothing (`docs/fix-commits.md` rule 3 forbids using the API to read a change).
- **`off_default` is 0:** backports that live only on a release branch fail guard (b). That is fail-closed and
  documented; it can only keep rows out of gold.
- **Writes:** one UPDATE per checked commit (advisory silver rows only, through the partial index), batched by 10,
  metered (steady). No grade is written.
- **A bad token** pauses the job after one request; unpause with `UPDATE fix_reach_spend SET paused = 0` once fixed.
- **Other hosts:** no credentials, https only, never redirected to GitHub, one request at a time, a refusing host
  is left alone for the tick.

## How to revert

- Pause without a deploy: `UPDATE fix_reach_spend SET paused = 1` in ti_control.
- Revert the PR: the cron and job go away. The migrations stay applied and are harmless (nullable columns, a partial
  index, an unused table); the loader then writes `reachable` again from the stored value, as before.
