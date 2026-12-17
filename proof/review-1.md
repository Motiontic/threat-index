# Fresh-context review, round 1 — epss-vulnrichment

Read-only reviewer subagent (no prior context), over `git diff main...6afbd4c`, following REVIEW.md and SPEC.md.
It ran the changed-area unit suites (24 tests) plus parsers, sources, `jobs.test.ts` and quiet-plan (333 tests): all passed.
It found that edited tests were adjusted to the new behaviour, not weakened.

## Blocking

1. `apps/collector/test/source-gaps.workers.test.ts:173` still expected `cisa-vulnrichment` to be skipped with
   "read from CVE List records". That case was removed on purpose: cisa-vulnrichment now has a git pull. The
   Workers pool in CI would have failed. **Fixed**: the case is now `['epss', 'loaded by its daily job']`. A planner
   Workers case was added: no cron plans `epss`, and a never-run `cisa-vulnrichment` is due on the 3-hourly tick.
   Neither ran here; Workers tests are not allowed on this Mac.

## Non-blocking

2. `epssDetail` and `ssvc` were gated on `visible` (not hidden), while SPEC E says display mode `full`. **Fixed** in
   `routes/entries.ts`. The bare score and the package-check ranking still need only `visible`, as SPEC part E
   says ("source is shown").
3. On `/ops`, `lastRun` ignored jobs, so EPSS's last run stayed on its old `skipped` run. **Fixed**: `ops.ts` reads
   the latest job per source and uses it when it is at or after the latest run, the same rule as `/v1/sources`.
4. First run was decided only by "no stored scores". If the loader lags, a second run would backfill again
   (about 486k rows). **Fixed**: a marker `lake/epss/epss/state/scores-sent.json` is written once a run sends
   scores, and the backfill happens only if there are no stored scores and no marker. It is written before the
   inbox, because the manifest must be the last object a job writes. Test: "backfills once". Still accepted: in
   steady state, a lagging loader means a day compares against stale stored rows, and that day's replaced value is
   not recorded in history (PROOF Risk).
5. The `epss_days` row is not guaranteed to land last, because chunks are loaded independently. **Closed**: the
   wrong ordering claim was removed from the comments in `epss-diff.ts` and `risk.ts`. "As of" can be up to one
   run ahead for a short time (PROOF Risk).
6. MCP `MAX_POINTS` 60 vs API up to 61 points, which could drop the "before" point. **Fixed**: `MAX_POINTS = 61`.

## Test gaps

- The backfill-only CVE now has a test: it gets no current row and no history.
- The backfill skip path (missing days) is already covered by the first-run test (13 of 14 days missing).
- **Not added:** the `MAX_EPSS_ROWS` throw. Exercising it needs more than 2M rows in a unit test. The guard is a
  single comparison (`epss-diff.ts`).
