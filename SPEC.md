# SPEC: every fix_refs write derives fix_commits

Dispatch task_866585603c5c. Found on staging on 19 Dec 2026: the collector's in-Worker step
(`apps/collector/src/step.ts`, step 13) writes the linker's rows, `fix_refs` included, with `writeRows` and never
derives `fix_commits`. Only the loader's chunk path (`apps/loader/src/consume.ts`) did. So `fix_refs` from sources
that run in the Worker never become fix commits, or leave a stale grade: github-repo-advisories had 872 of 1,078
`fix_refs` rows with no `fix_commits` row, and the incremental osv, github-advisory-db, cve-list and nvd runs are
affected the same way.

## Fix at the root

- `writeRows` (`packages/db/src/write.ts`) is the one function every data write goes through. When its rows hold
  `fix_refs`, it reads the vuln keys they touch before the write (`fixKeysTouched`) and derives `fix_commits` for
  them after it (`deriveFixCommitsFor`). Both move from `apps/loader/src/fix-commits.ts` to
  `packages/db/src/fix-commits.ts` unchanged: same guards (`own_record`, `reachable` never written by a derive),
  same grading (`deriveFixCommits` in `@ti/core`), same race handling (re-read rounds), idempotent.
- The derive writes at steady priority through the plain writer (`packages/db/src/write-rows.ts`,
  `writeRowsOnly`), so it is metered in the D1 budget like any write, as the loader's derive was.
- A deferred first-load write derives nothing (its rows were not written). A derive failure throws after the
  `fix_refs` rows are written; the caller retries (loader: the chunk; collector: the step), and the retry derives
  again.
- The loader stops calling the derive itself and logs `result.fixes`. The collector step logs
  `fix commits derived` with the summed counts.
- Only `write.ts` and `fix-commits.ts` may use the plain writer, and no module writes `fix_refs` with its own SQL;
  a unit test checks both, so a later write path cannot skip the derive.

## Backfill

`scripts/fix-commits-derive.mjs --env staging|production [--source <id>] [--exclude-source <id>]... [--apply]`, from a laptop with wrangler
logged in. It runs the same derive (bundled with esbuild) against the remote D1 through `wrangler d1 execute
--remote` (`packages/db/src/fix-commits-backfill.ts`: a D1 adapter that inlines bound values as SQL literals).

- Dry run by default: lists every vuln key with `fix_refs` (or only those with a row of `--source`), plans each with
  `planFixCommitsFor` (the derive's own read-and-plan step), and prints per source the keys whose `fix_commits`
  would change and the upserts and deletes, plus a rough "fix_refs rows with no fix_commits row" count.
- `--apply` derives the planned keys, 100 per call, then plans them again (expect 0) and prints the counts after.
- Writes are metered in `ti_control.budget` (steady). Idempotent: a second run plans nothing; a run that dies part
  way is run again.
- `--exclude-source` leaves out every key that has a row of that source (a derive reads all of a key's rows).
- Per source it reports the `fix_refs` rows that get a `fix_commits` row, new rows, and gold and silver gained.
- Run `--apply` from `main` after merge, never from the PR branch. The first staging apply leaves out
  github-repo-advisories (its extraction is being tightened in a separate PR).
- Production only with the owner's approval.

## Tests

The two Workers test files fail on main's code (Witness MTI-20 attempt 1: 6 failed tests); their deferred and
no-`fix_refs` cases pass there too, as they should.

- `packages/db/test/write-fix-commits.workers.test.ts`: `writeRows` of `fix_refs` leaves the derived row; grades
  across sources; a delete removes it; idempotent; derived writes are metered; a deferred first-load and rows with no
  `fix_refs` derive nothing.
- `apps/collector/test/step-fix-commits.workers.test.ts`: `runStep` with the real writer
  (`defaultDeps(env).writeRows`) leaves `fix_commits`.
- The loader path keeps its tests (`apps/loader/test/fix-commits.workers.test.ts`, now importing the moved module).
- `scripts/fix-refs-write-paths.test.ts`: the plain writer and raw `fix_refs` SQL stay out of every other module.
- `packages/db/src/fix-commits-backfill.test.ts`: literal inlining, the adapter, per-source counts.
