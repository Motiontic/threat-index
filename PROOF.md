# PROOF: vcdb never planned on 18 Dec (planner window and first-run cap), deferred runs leave a record

Spec: `SPEC.md`. Dispatch task_acdde6800e2d.

## Cause (staging, read with `wrangler d1 execute ti_control_staging --remote`, SELECTs only)

- vcdb runs: `unchanged` 15 Dec 14:46:25, `failed` 16 Dec 14:46:55 and 17 Dec 14:46:15 (`github-budget: GitHub
  request refused (hourly cap reached or stop active)`), then nothing on 18 Dec. Its cursor was last moved 10 Dec.
- `apps/collector/src/planner.ts:116` and `:126-129` (old, `0754a9c`): successes were read only from `since = at - 2 * max cadence` on, which is 2 days on
  the daily cron. At 18 Dec 14:45 the 15 Dec 14:46 success was just outside it, so vcdb had no `last`, and
  `planner.ts:159` (`if (!last && isHeavySource(source)) firstRunHeavy.push(source)`) put it in the first-run heavy
  cap (`FIRST_RUN_HEAVY_PER_TICK` = 2, least recently attempted first, `planner.ts:168-177`).
- The three candidates on the 18 Dec daily tick: cpe-dictionary (never succeeded; last attempt 17 Dec 14:45:35.1),
  trickest-cve (success 15 Dec, failed 16 and 17 Dec, the same window miss; last attempt 17 Dec 14:45:35.8) and vcdb
  (17 Dec 14:46:15). vcdb was the latest, so it was the one dropped; staging shows cpe-dictionary and trickest-cve
  started at 14:45 and no vcdb row. A capped source got no message and no row (`plan`, old `planner.ts:181-190`).
- Not #95: it changed the GitHub guard, not the planner. The 16 and 17 Dec failures were the old all-host stop
  (`github_stop` row after a 429, until midnight; `github_budget` hour 14 shows 0 requests on both days). Licence
  `ask` is not gating (`canIngest('ask')` is true and vcdb has no KV override), and the cursor is a settled SHA.

## What changed

- `apps/collector/src/planner.ts:144-151`: the last-success query has no window, so only a source that has never succeeded
  counts as a first run. `planSources` returns `{ due, held }` (`dueSources` keeps its signature). `plan` (`:209-233`) writes a
  `deferred` run (tick time, error `HELD_REASON`) for every due source the heavy cap holds back.
- `packages/core/src/control.ts`: new run status `deferred`.
- `apps/collector/src/step.ts:197`: a `github-deferred` refusal on step 0 ends the run `deferred`, not `skipped`
  (after progress it is still `ok`).
- `packages/core/src/source-health.ts`: a `behind` source whose latest run is `deferred` says so in its reason.

## Testing

- `pnpm build` (Biome, check-no-fetch, `tsc`, pure unit tests): exit 0; 201 files passed, 3 skipped; 2,410 tests passed, 5 skipped.
- New and changed tests:
  - `apps/collector/test/planner.workers.test.ts` "a daily git source whose last success is older than the window
    is due, not a capped first run": the 18 Dec history (success 3 days ago, failed 2 and 1 days ago) on the daily
    cron; vcdb is due from its cursor, not held; the never-run heavy daily sources still share the cap.
  - `planner.workers.test.ts` "records a deferred run for each due source held back by the first-run heavy cap":
    every held source gets one `deferred` row with `HELD_REASON`, started ones get none, and the held ones are
    planned the next day.
  - `apps/collector/test/step.workers.test.ts`: a step-0 `github-deferred` refusal ends `deferred` with its reason.
  - `packages/core/src/source-health.test.ts`: a deferred latest run shows in a `behind` reason and is not `failing`.
- **Fails on the old code:** the first commit (`d699ce1`) holds only the tests, on `main`'s code. Witness
  [`MTI-26`](https://app.witness.motiontic.com/d/MTI-26) attempt 1: build failed, `Failed Tests 3`. Locally the
  pure step fails 1 on the old code (the source-health test).
- Witness on the fix: [`MTI-26`](https://app.witness.motiontic.com/d/MTI-26) attempt 3 (`f4daa7d`): `witness/deploy`
  pass; all 6 `make ci` steps passed, gate files same as main, Workers tests 69 files passed. Attempt 2 (`d7bf719`)
  failed 2 existing `plan` tests ("notifies only on the 3-hourly cron", "sends in chunks of at most 100"): they pass
  a constant `newId`, so the new `deferred` rows collided on `runs.id`. Production ids are ULIDs; the tests now give
  unique ids.

## Risk

- Low. The success query now reads every `runs` row with an ok status (about 5,000 rows on staging today) once per
  tick instead of a window; `/v1/sources` already reads the whole table this way.
- `deferred` is a new `runs.status` value (free text column, no migration). `/v1/sources` passes it through as
  `lastRunStatus` (the MCP tool accepts `^[a-z_]{1,32}$`). Health treats it like any non-failed run.
- A held heavy source now writes one row per tick while it waits (on a new environment, up to about 23 rows per
  3-hourly tick until the first loads are done).

## How to revert

Revert this PR's commits. No data migration; existing `deferred` rows read as a non-success, non-failed status.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
