# SPEC: the hourly continue also resumes a deferred non-git first pass

## Problem

The planner's hourly continue tick (`CONTINUE_CRON`, `20 * * * *`) resumes only git sources whose cursor is
mid-range. Any other source whose run stopped at the GitHub hour (`github-deferred`) waits for its next cadence
tick, because `isDue` counts that run as a success.

On 18 Dec 2026, `github-repo-advisories` (daily) ran 12:01–12:30 UTC and stopped at the GitHub hourly cap with its
first pass at repo 166 of 225. The 14:45 UTC daily tick came under three hours later, so nothing ran until 14:45 on
19 Dec. That is about 26 hours lost for each hour of GitHub budget the pass uses.

## Behaviour

1. On the continue tick, a source that is not git is resumed from its saved cursor when all of these hold:
   - it has a pull config and is not loaded by a daily job, and its licence and KV override allow ingest;
   - its latest run ended `deferred` (step 0) or `ok` (after progress) with a `github-deferred` error, as `step.ts` writes it since #110. plan()'s own `deferred` row for a source the first-run heavy cap held back (`HELD_REASON`) does not count;
   - it has a cursor and a success behind it (a first load stays on `FIRST_RUN_CRON`);
   - its first pass is not finished: no earlier run ended `unchanged`, or `ok` without stopping short (step limit,
     `github-deferred`), and no first-load or big-file job completed. That is the same test as the step's
     `firstPass`;
   - it is not a heavy source (E2B jobs keep their own cap).
2. A run still running, a failed run, or a run that stopped at the step limit is not resumed this way.
3. The resumed step is an ordinary step: the same GitHub guard, hourly cap and per-source share
   (`GITHUB_SOURCE_HOURLY_SHARE`) apply. If the hour is still used, the run ends `deferred` at once, and the next hour
   tries again.
4. Git sources behave as before.

## Acceptance

- Workers tests in `apps/collector/test/planner.workers.test.ts` fail on the old planner and pass on the new one.
- `pnpm build` is clean; Witness `make ci` (Workers tests) is green.
