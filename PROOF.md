# witness-ci: Witness is the CI gate; deploys without GitHub Actions

Spec: `SPEC.md`. Branch `feat/witness-ci` on `main` at `1caa4a7`.

## Testing

All runs on the loop's Mac (macOS, arm64) unless stated. Raw outputs are kept outside the repo (they carry local
paths) and are summarised here; the lane report gives their location.

| What                                                                                  | Command                                                                                                                                                                     | Result                                                                                                                                                                                                                  |
| ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Quick gate, branch, Node 22.24.0                                                      | `pnpm build`                                                                                                                                                                | Biome, check-no-fetch, `tsc` pass; unit tests **163 files, 2,062 passed, 2 skipped, 0 failed**                                                                                                                          |
| Quick gate, `main` 1caa4a7 (a `git archive` copy), Node 22.24.0                       | `pnpm build`                                                                                                                                                                | **1 failed** (`launch.test.ts`, "a real out-of-memory abort ... is reported as such": `job process killed by SIGABRT`), 2,058 passed, 2 skipped                                                                         |
| Launch and scale tests, branch, Node 26.15.0 (nodejs.org tarball, SHASUMS256 checked) | `vitest run launch.test.ts launch.oom.test.ts search-index.scale.test.ts`                                                                                                   | launch tests all pass; scale test fails (`1632 <= 1600`)                                                                                                                                                                |
| Same on `main` 1caa4a7, Node 26.15.0                                                  | same, without the new file                                                                                                                                                  | both of PR #80's failures reproduce                                                                                                                                                                                     |
| New OOM tests against the old `launch.ts`                                             | `vitest run launch.oom.test.ts` with `main`'s `launch.ts`                                                                                                                   | 2 of 3 fail (the marker-after-long-trace and split-marker cases), so they test the fix                                                                                                                                  |
| Heap limit, `--max-old-space-size=1536`                                               | `node -p v8.getHeapStatistics().heap_size_limit`                                                                                                                            | Node 22: 1,584 MB; Node 26: 1,632 MB; Node 26 with `--max-semi-space-size=16`: 1,584 MB                                                                                                                                 |
| Witness config schema                                                                 | `RepoConfig` / `StackConfig` from `csakash/witness` `packages/contracts` (zod 4.6.7)                                                                                        | both valid; MSL's config is valid with the same checker (control)                                                                                                                                                       |
| Bootstrap against the real GitHub `main`                                              | the stored build command with the final `exec`s replaced by `echo`                                                                                                          | fetched `main` 1caa4a7, printed the `BOOTSTRAP` line, took the branch path                                                                                                                                              |
| Runner from `main` (simulated with a local bare repo whose `main` is this branch)     | `TI_CI_MAIN=... bash -c "$(main's run.sh)" ti-ci node no-fetch`                                                                                                             | runs `main`'s text; with `vitest.config.ts` edited, the summary lists it under "gate files that differ from main"; unedited, "same as main"                                                                             |
| Gate report hardening (same simulation)                                               | planted `refs/replace/<main>` in main's repo; added `packages/a b/package.json` and `packages/é/package.json`; edited `apps/web/package.json`; `main` ahead of the checkout | replace ref ignored; both odd paths reported (and listed under "unusual characters"); nested manifest reported; "behind main is unknown" note when main's commit is missing; `TI_CI_MAIN_GIT` is unset inside the steps |
| Laptop-safe steps of the final commit, Node 22.24.0                                   | `scripts/ci/run.sh node lint no-fetch typecheck test`                                                                                                                       | all 5 pass (unit tests 2,062 passed, 2 skipped)                                                                                                                                                                         |
| Node guard                                                                            | `scripts/ci/run.sh node no-fetch` on Node 26                                                                                                                                | `node` step fails with "CI runs Node 22 ...", exit 1; `no-fetch` still runs                                                                                                                                             |

**Not verified yet:**

- The full `make ci` (including `test-workers`) has **not run** on Linux Node 22, neither on `main` nor on this
  branch. Witness can't build this repo yet: its GitHub App is not installed on `Motiontic/threat-index` (PRs
  #79 and #80 have no checks at all), and no Witness project exists for it. Running it in E2B needs the owner's
  go-ahead to use an E2B key.
- No Witness build of `main` (`TI-0`) exists yet, for the same reason.
- The Witness start command and `serve-report.mjs` have not been booted in a Witness sandbox.
- The release sandbox is a proposal only; nothing in this PR deploys.

## Review

Fresh-context review plus security review, two cycles. Cycle 1: 8 findings (3 blocking: the gate report could be
faked by test code; the gate-file list missed nested manifests and configs; reviewers were pointed at the
PR-served preview). All fixed. Cycle 2: all 8 confirmed fixed; 1 new blocking (paths with spaces or non-ASCII
skipped by the gate report) and 3 notes (staging block not stopping on a failed check; noisy "behind" note in a
shallow checkout; `ls-tree --format` needs git 2.36). All four fixed in this commit and re-tested above; a third
review cycle was not run.

## Risk

- **Sensitive paths:** none touched (no `.github/workflows/**`, `wrangler.jsonc`, `scripts/deploy*`). CLAUDE.md
  (shared by every lane) changes its "Environments" and "Rules" bullets.
- **The gate files.** `Makefile`, `scripts/ci/**` and `witness/**` decide what CI checks; `REVIEW.md` now says
  so. Once this merges, every Witness build runs `main`'s `run.sh`, so a bug in it affects every PR until fixed
  on `main`.
- **What a PR can still do:** its own tests, Vitest configs, `biome.json` and `package.json` scripts run in CI.
  The summary lists any of them that differ from `main` for the reviewer.
- **`launch.ts`:** the OOM label now comes from the whole stderr stream, not only the 4 KB tail. A job that
  prints "allocation failed" in an ordinary log line and then exits non-zero would now be labelled
  `(out of memory)`; before, only if the line was in the last 4 KB. The job row's text changes; nothing else
  reads it.
- No secrets: the CI build gets none, and the config holds none.

## How to revert

`git revert <merge commit>`. If the Witness config was applied, apply the previous one (`witness config get`
history) or remove the project. The GitHub workflows were not changed, so nothing there needs restoring.
