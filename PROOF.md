# PROOF: every fix_refs write derives fix_commits

Spec: `SPEC.md`. Dispatch task_866585603c5c.

## What changed

- `packages/db/src/write.ts`: `writeRows` reads the vuln keys a write's `fix_refs` rows touch, writes, then derives
  `fix_commits` for them, and returns what the derive did as `fixes`. It is the function the loader and the
  collector both call, so every path that writes `fix_refs` derives the same way. A deferred first-load write
  derives nothing.
- `packages/db/src/fix-commits.ts` (moved from `apps/loader/src/fix-commits.ts`, logic unchanged): `fixKeysTouched`,
  `deriveFixCommitsFor`, and `planFixCommitsFor` (the derive's read-and-plan step, now exported for the backfill's
  dry run). The derive writes through `writeRowsOnly` (steady, metered).
- `packages/db/src/write-rows.ts`: the plain writer (`writeRowsOnly`, the old `writeRows` body), `DataWriteError`
  and `DatabaseMap`, re-exported from `write.ts`.
- `apps/loader/src/consume.ts`: no longer derives itself; logs `result.fixes` as before (`fixKeys`, `fixUpserts`,
  `fixDeletes`, `fixRounds`).
- `apps/collector/src/step.ts`: logs `fix commits derived` with the counts summed over a step's parts.
- Backfill: `scripts/fix-commits-derive.mjs` and `packages/db/src/fix-commits-backfill.ts` (see below).
- `docs/fix-commits.md`: where the derive runs, and the backfill.

## Testing

- `pnpm build` (Biome, check-no-fetch, tsc, pure unit tests): exit 0; 196 files, 2,352 tests passed, 5 skipped.
  - `scripts/fix-refs-write-paths.test.ts`: only `write.ts` and `fix-commits.ts` reach the plain writer, no module
    writes `fix_refs` with its own SQL, and the loader and the collector import `writeRows` from `@ti/db/write`.
  - `packages/db/src/fix-commits-backfill.test.ts`: literal inlining (quotes, numbered and bare placeholders, `?`
    inside literals, a JSON value holding quotes and semicolons, missing or unused values refused), the adapter
    (one call per batch, results in order, `first`), per-source counts.
- Workers tests (Witness `make ci`), one per write path:
  - `packages/db/test/write-fix-commits.workers.test.ts` (`writeRows`): a steady write of `fix_refs` leaves the
    derived row; a second source raises the grade; a delete removes it; the same rows again derive nothing; the
    derived writes are in the meter; a deferred first-load derives nothing; rows with no `fix_refs` derive nothing.
  - `apps/collector/test/step-fix-commits.workers.test.ts` (collector in-Worker step): `runStep` with the real
    writer (`defaultDeps(env).writeRows`) leaves the `fix_commits` row and logs `fix commits derived`.
  - Loader chunk path: `apps/loader/test/fix-commits.workers.test.ts`, unchanged but for the import.
- **Fails on the old code:** the first commit of this PR holds only the two new Workers test files, on `main`'s
  code. Witness [`MTI-20`](https://app.witness.motiontic.com/d/MTI-20) on it: build failed, `Failed Tests 6`: the
  five `writeRows` tests that expect a derived row, a `fixes` result or a metered derive, and the collector step
  test. (The deferred and no-`fix_refs` cases pass on old code too, as they should.)
- Witness on the fix: CI_GREEN_PLACEHOLDER

## Backfill (staging)

`node scripts/fix-commits-derive.mjs --env staging` (dry run), then `--apply`. It runs the Workers' own derive
against the remote D1 through `wrangler d1 execute --remote`: same grading, guards and steady D1 meter.

Before (18 Dec 2026, dry run): 63,426 vuln keys with `fix_refs` read; 1,183 would change, 3,062 upserts, 0 deletes.

| source                 | keys | upserts | deletes |
| ---------------------- | ---: | ------: | ------: |
| cve-list               |  710 |   1,927 |       0 |
| github-advisory-db     |  145 |     324 |       0 |
| github-repo-advisories |  449 |   1,080 |       0 |
| nvd                    |   65 |     135 |       0 |
| osv                    |   98 |     205 |       0 |

A key with rows from two sources counts in both. Rough check, `fix_refs` rows with no `fix_commits` row for the
same vuln, repo and ref (some rightly derive none, e.g. a host with no commit page):

| source                 | fix_refs | no fix_commits, before | after |
| ---------------------- | -------: | ---------------------: | ----: |
AFTER_TABLE_PLACEHOLDER

## Risk

Medium-low. `writeRows` is the write path for all data; the only change for rows without `fix_refs` is one array
scan. For rows with `fix_refs` the collector now does what the loader already did: a few reads per 50 keys, two
rounds, and the difference written at steady priority and metered. A derive failure makes the collector step
retry (the `fix_refs` are already written; the retry derives again), which is how the loader already behaved.
The backfill writes only `fix_commits` and `ti_control.budget`, by primary key, idempotently.
Flag for a human reviewer: `packages/db/src/write.ts` and `write-rows.ts` (every D1 data write, the budget meter).

## How to revert

Revert the merge commit: the loader derives again by itself and the collector stops deriving. `fix_commits` rows
the collector or the backfill wrote are correct derivations and need no undoing; to remove them anyway, the next
loader derive for the same keys rewrites them from `fix_refs`.
