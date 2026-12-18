# SPEC: vcdb never planned on 18 Dec (planner window and first-run cap), deferred runs leave a record

Dispatch task_acdde6800e2d. On MTI staging, vcdb (git, daily, licence `ask`) last succeeded on 15 Dec (`unchanged`,
14:46). It failed on 16 and 17 Dec with `PatternError: github-budget: GitHub request refused (hourly cap reached or
stop active)`. On 18 Dec it got no run row at all in `ti_control_staging.runs`, while trickest-cve (also daily git)
ran `ok` at 14:45.

## Root cause

`dueSources` (`apps/collector/src/planner.ts`) read successes only within a window of twice the longest cadence on
the tick (`since = at - 2 * max(CADENCE_MS)`), which is 2 days on the daily cron (`45 14 * * *`). On 18 Dec at 14:45
vcdb's success (15 Dec 14:46) was 2 days and a minute old, so `last` was empty and vcdb read as a source that had
never succeeded. Git sources count as heavy (`isHeavySource`), so it joined `firstRunHeavy`, which is capped at
`FIRST_RUN_HEAVY_PER_TICK` (2), least recently attempted first. Its rivals were cpe-dictionary (never succeeded, last
attempt 17 Dec 14:45:35.1) and trickest-cve (same history as vcdb: success 15 Dec, failed 16 and 17 Dec; last attempt
17 Dec 14:45:35.8). vcdb's last attempt was 17 Dec 14:46:15, latest of the three, so it was the one dropped. A capped
source got no message and no run row.

PR #95 reaching staging the same morning did not cause it: its changes (per-source shares, `github-deferred`) do
not touch the planner. The 16 and 17 Dec failures were the old all-host GitHub stop (one `github_stop` row after a
429, until midnight; `github_budget` shows 0 requests in hour 14 on both days); #95's per-host stops and deferrals
replace that message.

## Fix

1. The planner reads each source's last success over all time, not the window. Only a source that has never
   succeeded is a first run, so only those share the heavy cap. A source that fails any number of days in a row
   stays due on each cadence tick.
2. A due source the planner holds back (the heavy first-run cap) gets a run row: status `deferred`, the tick's time,
   and an error that says why (`HELD_REASON`). `planSources` returns `{ due, held }`; `dueSources` stays.
3. New run status `deferred` (`RUN_STATUSES`): the run did no work, and the source goes on later from its saved
   cursor. The step-0 GitHub deferral (the hour's cap or the source's share) now ends `deferred` instead of
   `skipped`, so `/v1/sources` `lastRunStatus` tells a paced source from one with nothing to do. After progress it
   stays `ok`, as before.
4. Source health: a `behind` source whose latest run is `deferred` says so in its reason (/ops).

## Could the old failures come back?

A 429 or rate-limit 403 still stops a host and fails the run that hits it (that is a real refusal). Since #95 the
stop is per host and pacing refusals defer instead of failing. With this fix a failed or deferred day no longer
makes a source look never run, so the next cadence tick starts it.

## Out of scope

No migration (`runs.status` is free text). No change to the GitHub guard.
