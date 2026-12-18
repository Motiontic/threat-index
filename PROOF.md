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

- `pnpm build` (Biome, check-no-fetch, tsc, pure unit tests): exit 0; 196 files, 2,353 tests passed, 5 skipped.
  - `scripts/fix-refs-write-paths.test.ts`: only `write.ts` and `fix-commits.ts` reach the plain writer, no module
    writes `fix_refs` with its own SQL, and the loader and the collector import `writeRows` from `@ti/db/write`.
  - `packages/db/src/fix-commits-backfill.test.ts`: literal inlining (quotes, numbered and bare placeholders, `?`
    inside literals, a JSON value holding quotes and semicolons, missing or unused values refused), the adapter
    (one call per batch, results in order, `first`), key selection with `--exclude-source`, per-source counts
    (new rows, gold and silver gained, grades lowered, `fix_refs` derived).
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
- Witness on the fix: [`MTI-20`](https://app.witness.motiontic.com/d/MTI-20) attempt 3 (`153bf18`): `witness/deploy`
  pass. (Attempt 2 failed: PROOF.md held an unformatted placeholder table that Biome rejects, and the web smoke
  check reported `ti-api answered 500 for /v1/entries/CVE-1900-0500`, a stub that answers 500 on purpose; this PR
  touches nothing in `apps/web`, and attempt 3 passed.)

## Backfill (staging)

`node scripts/fix-commits-derive.mjs --env staging` (dry run), then `--apply`. It runs the Workers' own derive
against the remote D1 through `wrangler d1 execute --remote`: same grading, guards and steady D1 meter.

**Before** (dry run, 18 Dec 2026 ~14:00 UTC): 63,433 vuln keys with `fix_refs` read; 1,190 keys would change: 3,076
`fix_commits` upserts (2,848 new rows, the rest re-graded or with new evidence), 0 deletes; gold +1,385, silver
+438, no grade lowered.

| source                 | keys | fix_refs derived | upserts | new rows | gold + | silver + |
| ---------------------- | ---: | ---------------: | ------: | -------: | -----: | -------: |
| cve-list               |  717 |            1,925 |   1,941 |    1,925 |  1,385 |      433 |
| github-advisory-db     |  145 |               39 |     248 |       39 |      0 |        0 |
| github-repo-advisories |  449 |              872 |   1,078 |      872 |      0 |        0 |
| nvd                    |   65 |                9 |      91 |        9 |      0 |        5 |
| osv                    |   98 |                6 |     145 |        6 |      0 |        0 |

A row named by two sources counts in both. "fix_refs derived": that source's `fix_refs` rows with no `fix_commits`
row now that get one. The rough SQL check (`fix_refs` rows with no `fix_commits` row for the same vuln, repo and
ref) read cve-list 1,925, github-repo-advisories 872, github-advisory-db 39, nvd 10, osv 6, matching the hand-check
table of PR #105 (cve-list was 1,878 there, 1,385 of them gold; rows have arrived since). The one nvd row left
rightly derives none: a pull request on `git.spip.net` (CVE-2026-33549, `pr:131`), a host with no known pull-request
page, so no row is stored (docs/fix-commits.md).

**First apply (not run yet).** Order: Witness green, review, merge, then apply from `main`, leaving out
github-repo-advisories (its refs measured 0.750 precision in #105; a separate PR tightens that extraction, and they
are derived after it lands):

```sh
node scripts/fix-commits-derive.mjs --env staging --exclude-source github-repo-advisories          # dry run
node scripts/fix-commits-derive.mjs --env staging --exclude-source github-repo-advisories --apply
```

Its dry run on head `153099d` (after review: gold is kernel `cna_git` only, so 6 non-kernel CNA rows that the
first dry run counted as gold are silver): 449 of 63,443 keys left out (every key a github-repo-advisories row
names); 751 keys to derive, 2,009 upserts (1,989 new), 0 deletes; gold +1,379, silver +457, none lowered. Leaving
those keys out costs the other sources nothing: every row of theirs that needs deriving is still covered.

| source             | keys | fix_refs derived | upserts | new rows | gold + | silver + |
| ------------------ | ---: | ---------------: | ------: | -------: | -----: | -------: |
| cve-list           |  727 |            1,938 |   1,954 |    1,938 |  1,379 |      452 |
| github-advisory-db |   15 |               39 |      42 |       39 |      0 |        0 |
| nvd                |    7 |                9 |      12 |        9 |      0 |        5 |
| osv                |   15 |                6 |      25 |        6 |      0 |        0 |

cve-list grew from 1,925 to 1,938 underived rows between the two dry runs (new rows keep arriving until this is
deployed). `--apply` refuses a plan with any delete or lowered grade, and re-plans each 20-key batch before it writes.

`--apply` prints the plan left after it (expect 0) and the rough check again; the after counts go in the evidence
of the apply. Note: once this is deployed, a collector run that writes github-repo-advisories `fix_refs` derives
them, as it should for every source; holding that source back fully means landing its extraction fix first.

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
