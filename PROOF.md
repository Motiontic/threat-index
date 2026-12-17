# witness-ci: Witness is the CI gate; GitHub Actions stays as a dormant fallback

Spec: `SPEC.md`. Branch `feat/witness-ci` on `main` at `1caa4a7`.

## Testing

Runs are on the loop's Mac (macOS, arm64) unless stated; the two full `make ci` runs are on Linux in E2B, with
the app's own E2B key, which the owner approved for these runs on 17 Dec 2026 (no other secret entered the
sandboxes; both were killed after the run). Raw outputs are kept outside the repo (they carry local
paths) and are summarised here: the loop's scratch folder `witness-ci-proof/` (`e2b-runs/` holds each E2B run's console
log and `.witness-evidence/ci/`); the lane report gives the full path.

| What                                                                                  | Command                                                                                                                                                                     | Result                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Full CI, this branch (8c274cb), Linux, Node 22.23.3**                               | E2B `ti-loop-runner` (4 vCPU, 8 GB, Ubuntu 24.04): clone, `pnpm install --frozen-lockfile`, then the config's exact build command (the bootstrap)                           | Bootstrap fetched `main` 1caa4a7, printed `BOOTSTRAP`, ran the branch's `run.sh`: **all 6 steps pass**, exit 0. Unit tests 163 files, 2,062 passed, 2 skipped; Workers tests 62 files, 1,172 passed; `@ti/web` Workers smoke 32 routes passed (fixtures and api)                          |
| **Full CI, `main` 1caa4a7, Linux, Node 22.23.3**                                      | same sandbox template; the branch's `Makefile` and `scripts/ci/run.sh` copied onto `main`'s tree; `make ci`                                                                 | **all 6 steps pass**, exit 0. Unit tests 162 files, 2,059 passed, 2 skipped; Workers tests 62 files, 1,172 passed; `@ti/web` smoke passed. The launch OOM test passes here: the Linux stack trace fits in the 4 KB tail, so the bug shows only where the trace is longer (macOS, Node 26) |
| Witness can run a release project with PR builds off?                                 | read `csakash/witness` at `13bcefe`: `apps/api/src/features/consumer.ts`, `features/reconcile.ts`, `packages/resolver/src/graph.ts`, `apps/api/src/routes/base-deploy.ts`   | **No.** Every non-fork PR in a repo is built in each project holding it; the only off switch is `deployable: false`, which `base-deploy` refuses; `base-deploy` takes no tag. So `TI-REL` was not set up and the token is on no project                                                   |
| Quick gate, branch, Node 22.24.0                                                      | `pnpm build`                                                                                                                                                                | Biome, check-no-fetch, `tsc` pass; unit tests **163 files, 2,062 passed, 2 skipped, 0 failed**                                                                                                                                                                                            |
| Quick gate, `main` 1caa4a7 (a `git archive` copy), Node 22.24.0                       | `pnpm build`                                                                                                                                                                | **1 failed** (`launch.test.ts`, "a real out-of-memory abort ... is reported as such": `job process killed by SIGABRT`), 2,058 passed, 2 skipped                                                                                                                                           |
| Launch and scale tests, branch, Node 26.15.0 (nodejs.org tarball, SHASUMS256 checked) | `vitest run launch.test.ts launch.oom.test.ts search-index.scale.test.ts`                                                                                                   | launch tests all pass; scale test fails (`1632 <= 1600`)                                                                                                                                                                                                                                  |
| Same on `main` 1caa4a7, Node 26.15.0                                                  | same, without the new file                                                                                                                                                  | both of PR #80's failures reproduce                                                                                                                                                                                                                                                       |
| New OOM tests against the old `launch.ts`                                             | `vitest run launch.oom.test.ts` with `main`'s `launch.ts`                                                                                                                   | 2 of 3 fail (the marker-after-long-trace and split-marker cases), so they test the fix                                                                                                                                                                                                    |
| Heap limit, `--max-old-space-size=1536`                                               | `node -p v8.getHeapStatistics().heap_size_limit`                                                                                                                            | Node 22: 1,584 MB; Node 26: 1,632 MB; Node 26 with `--max-semi-space-size=16`: 1,584 MB                                                                                                                                                                                                   |
| Witness config schema                                                                 | `RepoConfig` / `StackConfig` from `csakash/witness` `packages/contracts` (zod 4.6.7)                                                                                        | both valid; MSL's config is valid with the same checker (control)                                                                                                                                                                                                                         |
| Bootstrap against the real GitHub `main`                                              | the stored build command with the final `exec`s replaced by `echo`                                                                                                          | fetched `main` 1caa4a7, printed the `BOOTSTRAP` line, took the branch path                                                                                                                                                                                                                |
| Runner from `main` (simulated with a local bare repo whose `main` is this branch)     | `TI_CI_MAIN=... bash -c "$(main's run.sh)" ti-ci node no-fetch`                                                                                                             | runs `main`'s text; with `vitest.config.ts` edited, the summary lists it under "gate files that differ from main"; unedited, "same as main"                                                                                                                                               |
| Gate report hardening (same simulation)                                               | planted `refs/replace/<main>` in main's repo; added `packages/a b/package.json` and `packages/é/package.json`; edited `apps/web/package.json`; `main` ahead of the checkout | replace ref ignored; both odd paths reported (and listed under "unusual characters"); nested manifest reported; "behind main is unknown" note when main's commit is missing; `TI_CI_MAIN_GIT` is unset inside the steps                                                                   |
| Laptop-safe steps of the final commit, Node 22.24.0                                   | `scripts/ci/run.sh node lint no-fetch typecheck test`                                                                                                                       | all 5 pass (unit tests 2,062 passed, 2 skipped)                                                                                                                                                                                                                                           |
| Node guard                                                                            | `scripts/ci/run.sh node no-fetch` on Node 26                                                                                                                                | `node` step fails with "CI runs Node 22 ...", exit 1; `no-fetch` still runs                                                                                                                                                                                                               |

**Not verified yet:**

- No Witness build yet, of a PR or of `main` (`TI-0`): the Witness GitHub App is not installed on
  `Motiontic/threat-index` and no project exists (the owner is setting both up). The E2B runs above use the same
  commands as the Witness config, in the repo's own loop-sandbox template, not Witness's.
- `ci.yml` running `make ci` has not run on GitHub Actions (the workflow is disabled).
- The Witness start command and `serve-report.mjs` have not been booted in a Witness sandbox.
- Nothing in this PR deploys. The owner's production path (a Witness release project `TI-REL`) is blocked:
  Witness builds every PR in every project that can `base-deploy` (`docs/deploy.md`, Production).

## Review

Fresh-context review plus security review, three cycles. Cycle 1: 8 findings (3 blocking: the gate report could be
faked by test code; the gate-file list missed nested manifests and configs; reviewers were pointed at the
PR-served preview). All fixed. Cycle 2: all 8 confirmed fixed; 1 new blocking (paths with spaces or non-ASCII
skipped by the gate report) and 3 notes (staging block not stopping on a failed check; noisy "behind" note in a
shallow checkout; `ls-tree --format` needs git 2.36). All four fixed and re-tested above.

Cycle 3, on the owner-decision changes (`ci.yml`, docs, the Witness check): a fresh-context reviewer re-read the
Witness source and confirmed the "can't turn PR builds off" finding; 0 blocking, 5 notes, all fixed: the claim now
says "every PR in the project's repos" and names the separate-release-repo workaround; the "never a Witness build
secret" lines say "on a project that builds PRs"; the docs say the Actions fallback runs the PR's own `run.sh`
(no gate-files report); the E2B logs' location and the owner's go-ahead are recorded; this cycle and the
Witness-source check are listed. It confirmed `make ci` works under the workflow's setup.

## Risk

- **Sensitive path: `.github/workflows/ci.yml`** (owner-requested): its own steps (`pnpm install`, lint,
  typecheck, test, test:workers) become `make ci`, which adds `--frozen-lockfile`, check-no-fetch and the Node 22
  check. The workflow stays disabled. `deploy.yml`, `wrangler.jsonc` and `scripts/deploy*` are untouched. CLAUDE.md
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
history) or remove the project. The revert also restores `ci.yml`'s old steps; it is disabled either way.
