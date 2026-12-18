# PROOF: the hourly continue also resumes a deferred non-git first pass

The hourly continue cron (`planner.ts`, `CONTINUE_CRON`) resumed only git sources. A non-git source whose run
stopped at the GitHub hour (`github-deferred`) waited for its next cadence tick, because `isDue` counts that run as
a success. On 18 Dec 2026, `github-repo-advisories` (daily) stopped at repo 166 of 225 at 12:30 UTC, and its next run
was the 14:45 UTC tick on 19 Dec. (Found while measuring #106.) Built on #110: `planSources` returns `{due, held}`, the last-success query covers all
time, and a step-0 GitHub pacing stop ends `deferred`.

## What changed

- **`apps/collector/src/planner.ts`.**
  - On the continue tick every source with a pull config is a candidate, not only git ones.
  - A non-git candidate is planned from its cursor only when:
    - its latest run was `github-deferred` (`isGithubDeferredRun`: `deferred` before any progress or `ok` after it, with a `github-deferred:` error);
    - it has a cursor and a success;
    - its first pass is not finished (`PASS_DONE_SQL`, the same test as the step's `firstPass`);
    - it is not heavy.
  - The latest-run query also reads `error`.
  - Git sources are unchanged.
- **The step is unchanged.** A resumed run goes through the same GitHub guard: the hourly cap and the per-source
  share (`GITHUB_SOURCE_HOURLY_SHARE`, 1,000). A source whose hour is still used ends `deferred` at once and is tried
  the next hour.

## Testing

- `pnpm build` is clean: Biome, `tsc`, and 2,417 unit tests passed, 5 skipped.
- **New Workers tests** (`apps/collector/test/planner.workers.test.ts`, run by Witness `make ci`; Workers tests do not
  run on a laptop). On the old planner, the source is not a continue candidate, so the two `toContain` checks fail.
  - A deferred first pass of `github-repo-advisories` with a cursor is planned on the continue tick, from that
    cursor. The daily tick at the same time does not plan it.
  - A continued run paced before any progress (`deferred`, as `step.ts` ends it since #110) goes on the next hour.
  - A running run, a failed run, a step-limit stop and a missing cursor are not resumed.
  - The same deferral after a finished pass is not resumed: a later pass waits for its daily tick.
  - plan()'s `deferred` row for a held source (`HELD_REASON`) does not make a source resumable: not for a non-heavy
    source with a success and a cursor (the error is not `github-deferred`), and not for a heavy non-git source with
    a cursor (no success, and heavy sources are never resumed here).
- The existing continue test still holds: a non-git source with a JSON-looking cursor and an ordinary success is not
  continued.

## Risk

- **More GitHub reads per day for a source in its first pass.** That is the point: it uses each hour's share instead
  of one hour a day. The cap and the per-source share bound it, as for git sources.
- **One more D1 read per continue tick.** It reads which candidate sources have finished a pass (`runs` by
  `source_id`, which `runs_by_source` indexes, plus `jobs`). The latest-run and success queries now cover every pull
  source on this tick, with the same window as the 3-hourly tick, so their cost per tick matches that tick's.
- **A source stuck deferring** (a cap that never frees) would be tried every hour and end `deferred` at once each
  time. That costs one queue message and one guard read an hour.

## How to revert

Revert this PR's commit. The planner goes back to resuming only git sources. No migration, no data change.
