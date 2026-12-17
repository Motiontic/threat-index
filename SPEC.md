# witness-ci: Witness is threat-index's CI gate; GitHub Actions stays as a dormant fallback

Spec written 2026-12-17 against `main` at `1caa4a7`. Loop: `witness-ci`, branch `feat/witness-ci`.

## Context

Both GitHub workflows (`.github/workflows/ci.yml`, `deploy.yml`) were disabled by hand on 24 Nov 2026
(`gh api repos/Motiontic/threat-index/actions/workflows`: `CI disabled_manually`, `Deploy disabled_manually`,
both updated 2026-11-24). Since then 15 PRs (#66 to #80) merged with no CI, and staging and production stopped
deploying. The repo's rule (CLAUDE.md, "Environments") is that staging deploys after CI passes on `main` and
production ships only with a reviewer's approval, so today nothing can ship by the rules. The owner wants
Witness, not GitHub Actions, as the CI layer. The house pattern is MSL's (`Motiontic/msl/witness/`), including
"the gate can't be weakened by the PR it checks" (`msl/docs/security/gate.md`).

## What Witness can and can't do (read from its docs and its source, 17 Dec 2026)

- It builds every pull request on its own: a PR event starts a deployment whose install and build steps run in
  a fresh E2B sandbox, and the `witness/deploy` check on the PR turns red when a step fails.
- A push to `main` builds nothing. It only invalidates a cache and, after a 10-minute debounce, may rebuild the
  project's install-only snapshot (`apps/api/src/features/consumer.ts`, `snapshots/builds.ts` in
  `csakash/witness`). A full build of `main` is `witness base-deploy`: deployment `<KEY>-0`, the same
  install, build, start and health gate as a PR.
- It has no approvals and no deploy step. A secret reaches a build only when one of the owner's paired devices
  unlocks it, and every secret listed in `buildSecrets` is readable by the PR's own code (its `pnpm install`
  scripts and tests run in the same build).
- It needs one deployable service per repo (start, port, health path); a build that fails never boots.
- The sandbox runs Node 22.

## Design

### The CI check (`make ci`, `scripts/ci/run.sh`)

`make ci` runs `pnpm install --frozen-lockfile`, then `scripts/ci/run.sh`, which runs these steps in order and
runs every step even after one fails, so one build reports everything that is broken:

| Step | Command | Before (ci.yml) |
|---|---|---|
| `node` | refuses a Node major other than 22 | (implicit: `node-version: 22`) |
| `lint` | `biome check .` | `pnpm lint` (first half) |
| `no-fetch` | `node scripts/check-no-fetch.mjs` | `pnpm lint` (second half) |
| `typecheck` | `tsc --noEmit` in every package but web, then web's `typecheck` | `pnpm typecheck` |
| `test` | `vitest run` | `pnpm test` |
| `test-workers` | `vitest run --config vitest.workers.config.mts`, then web's `test:workers` | `pnpm test:workers` |

Each step's log is `.witness-evidence/ci/<step>.log` (gitignored) and is also printed to the build output, so
Witness's feedback event can name the file and line. The verdict is `.witness-evidence/ci/summary.txt`.

The `node` step exists because results are not comparable across Node majors (see "The two Node 26
failures"). `.nvmrc` says 22.

### Witness config (`witness/threat-index.config.json`)

One service, `ti-ci`, Node 22, port 8000:

- **install:** `pnpm install --frozen-lockfile`. No secret exists in this project, so none reaches it.
- **build:** a bootstrap stored on Witness, not in the PR (below), that runs `main`'s `scripts/ci/run.sh`
  against the PR's tree.
- **start:** `scripts/ci/serve-report.mjs`, which serves the summary at `/` and each step's log at
  `/logs/<step>`, and nothing else. It only starts after the build passed.
- **health:** `/health`; routes `/health` and `/`.
- No secrets, no `buildSecrets`, no wiring beyond `PORT`, no migrations, no database branch.

A Workers preview of the app itself (`wrangler dev` in the sandbox) is out of scope; `pnpm preview` still
covers that.

### The gate can't be weakened by the PR it checks

- **Witness builds from the config stored on Witness**, never from the PR's copy. `witness/threat-index.config.json`
  is the record of it; the owner loads `main`'s copy with `witness config set` after a merge that changes it.
- **`main` decides which steps run and what the verdict is.** The build command is a bootstrap: in a shell with
  `GIT_CONFIG_GLOBAL=/dev/null` and absolute paths (`/usr/bin/git`, `/bin/bash`), it fetches `main` from the
  explicit URL `https://github.com/Motiontic/threat-index.git` into a new bare repo outside the PR's checkout
  (never through the PR's `.git`, so a changed remote or `insteadOf` changes nothing), reads
  `scripts/ci/run.sh` from it and runs that text from memory (`bash -c`). A PR's edit to `run.sh` or the
  `Makefile` changes nothing in its own build. The repo is public, so the fetch needs no token.
- **Bootstrap.** Until this PR merges, `main` has no `run.sh`, so the bootstrap says
  `ti-ci: BOOTSTRAP: ...` and runs the branch's copy. After the merge, every build runs `main`'s.
- **What a PR still controls, and how that is caught.** The steps run the PR's own tools and tests: its
  `biome.json`, Vitest configs, `package.json` scripts and test files. That is inherent to CI. Before any step runs,
  `main`'s runner compares every file that decides what CI checks (`GATE_PATTERN` in `run.sh`: the runner,
  `witness/`, every `package.json`, `tsconfig*.json`, `vitest*` and `biome.json` at any depth, the lockfile and
  pnpm settings, the scripts steps call) with `main`, using a `main` repo whose path the steps never see and no
  replace refs, and prints `ti-ci: gate files that differ from main (a person must review these): ...` in the build log, before the first step and again at the end.
  `REVIEW.md` asks the reviewer to read that line in the build log; the preview is served by the PR's own code
  and is not evidence. This does not hold against a deliberately malicious PR, whose install scripts run in the
  same sandbox first; human review is the control there.

### `main` builds

Witness does not build `main` by itself. After each merge the owner (or the wave driver) runs
`witness base-deploy`, which builds `main`'s head as deployment `TI-0` with the same config. Its result is the
"CI passed on main" that the deploy rule needs. Asking Witness for an automatic build on a push to the target
branch is a follow-up for the Witness project, not this repo.

### Deploys (owner decision, 17 Dec 2026)

What has to hold: staging deploys only a `main` commit whose Witness build is green; production ships only
with the owner's explicit approval; production never deploys from a laptop or a loop; deploy credentials never
enter a PR build (any PR's code can read a Witness build secret, so `CLOUDFLARE_API_TOKEN` must never be one on
a project that builds PRs).

- Staging: after `TI-0` is green for `main`'s head, the owner runs `pnpm deploy:staging` from a clean root
  checkout at exactly that commit (`docs/deploy.md`).
- Production, chosen by the owner: a separate Witness release project `TI-REL` that never builds PRs; only an
  owner-triggered `base-deploy` of a `v*` tag on `main`, which runs `make ci` and then
  `scripts/deploy.mjs production` with `CLOUDFLARE_API_TOKEN` as its only build secret. The owner also said:
  first check Witness can run a project with PR builds off, and if it can't, stop and report.
- **Result: it can't.** In the Witness source (`csakash/witness` at `13bcefe`), every same-repo PR is built in
  every project that has the repo (`apps/api/src/features/consumer.ts`, `reconcile.ts`); the only off switch is
  `deployable: false`, and `base-deploy` refuses a project with no deployable repo
  (`apps/api/src/routes/base-deploy.ts`). `base-deploy` also takes no tag, only the target branch head. So this
  loop stops there: no `TI-REL` config, no token anywhere. `docs/deploy.md` records what Witness needs (a
  per-project PR-builds-off switch and a `base-deploy` of a tag or commit), the owner's stopgaps meanwhile, and
  one workaround the owner could choose (a release project over a separate private repo only the owner can
  push to, whose build clones `threat-index` at a tag); it is not built here.

### The GitHub workflows (owner decision, 17 Dec 2026)

Kept, disabled, as a dormant fallback. `ci.yml` now runs `make ci` instead of its own list of steps, so
switching it back on runs the same check as Witness, minus Witness's protection: on Actions the PR's own
`run.sh` runs and there is no gate-files report. `deploy.yml` is unchanged (it already runs
`pnpm deploy:staging` / `pnpm deploy:production`). `.github/workflows/**` is a sensitive path: the `ci.yml`
change needs the owner's review.

## The two Node 26 failures (from PR #80's notes)

- **`e2b/jobs/src/launch.test.ts`, "a real out-of-memory abort ... is reported as such".** A real bug, not a
  Node 26 quirk. `supervise` looked for the out-of-memory marker only in the last 4,096 bytes of stderr. V8
  prints "heap out of memory" *before* a native stack trace, and that trace is longer than 4 KB on macOS (8 KB
  with Node 22.24) and on Node 26, so the job row said `killed by SIGABRT` with no `(out of memory)`. Fix: scan
  the whole stderr stream for the marker as it arrives (with a 64-byte carry for a marker split across two
  chunks); the 4 KB tail stays as it was. New tests: `e2b/jobs/src/launch.oom.test.ts` (marker before
  a long trace; marker split across two writes; no marker). The existing test is unchanged. On Linux with Node 22
  (the E2B run of `main`), the trace fits in 4 KB and the old code passes, which is why CI never caught it.
- **`search-index.scale.test.ts`, heap limit 1632 > 1600.** Not a product bug on the Node production runs.
  With `--max-old-space-size=1536`, `heap_size_limit` is 1,584 MB on Node 22 and 1,632 MB on Node 26: V8 in
  Node 26 defaults to a 32 MB semi-space instead of 16 MB, so the young generation is 48 MB larger (pinning
  `--max-semi-space-size=16` gives 1,584 MB on both). The E2B template pins `node:22-bookworm-slim` and CI runs
  Node 22, so the test's ceiling is right for the runtime it guards. Fix: CI refuses a Node major other than 22
  (`node` step, `.nvmrc`), so this can't be misread as a regression again. The test and its threshold are
  unchanged. If the template ever moves to Node 26, the job's heap grows by 48 MB unless `launch.ts` pins the
  semi-space; that is noted for the owner, not changed here.

## Acceptance criteria

1. `witness/threat-index.config.json` is a valid Witness `RepoConfig` (checked against `@witness/contracts`'
   schema), with no secrets.
2. `make ci` runs the six steps above; a failing step fails the run, and every step still runs.
3. The Witness build runs `main`'s `run.sh` once `main` has one, and the branch's copy (with a `BOOTSTRAP`
   line) until then.
4. The gate-files list appears in the summary when a gate file differs from `main`.
5. The launch OOM tests pass on Node 22 and Node 26; on the base commit the new tests fail.
6. `witness/README.md`, `docs/deploy.md`, CLAUDE.md, CONTRIBUTING.md, REVIEW.md and the implementation plan say
   Witness is the CI and how to deploy.
7. No change under any `wrangler.jsonc` or `scripts/deploy*`. The only workflow change is `ci.yml` running
   `make ci` (owner-requested; sensitive path).

## Out of scope

The `TI-REL` release project (blocked on Witness); a Workers preview in Witness; deleting the GitHub workflows; applying the config or
setting anything on Witness (owner).
