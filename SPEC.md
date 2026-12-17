# witness-ci: Witness is threat-index's CI gate, and deploys run without GitHub Actions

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

### Deploys without GitHub Actions (proposal; the owner decides)

What has to hold: staging deploys only a `main` commit whose Witness build is green; production ships only
with the owner's explicit approval; production never deploys from a laptop or a loop; deploy credentials never
enter a PR build (any PR's code can read a Witness build secret, so `CLOUDFLARE_API_TOKEN` must never be one).

**Proposed: a release sandbox.** A new script, `scripts/release.mjs <staging|production> <commit>`, run by the
owner. It runs nothing locally but orchestration: it creates a fresh E2B sandbox (Node 22), clones the public
repo at `<commit>` there, checks `<commit>` is `origin/main`'s head (staging) or an ancestor of it with a `v*`
tag on it (production), runs `make ci` again in that sandbox, and only then passes the Cloudflare token into the
sandbox and runs `scripts/deploy.mjs <target>` there. Production also asks the owner to type the short commit
to confirm: that is the approval. Separate Cloudflare tokens for staging and production keep a staging run from
touching production. This keeps every rule above: the deploy runs in a sandbox, not on the laptop; the token
lives only in the owner's environment and that one sandbox. It is built in its own loop after the owner
approves the design (it touches `scripts/deploy*`, a sensitive path).

**Until then (interim, documented in `docs/deploy.md`):**

- Staging: after `TI-0` is green for `main`'s head, the owner runs `pnpm deploy:staging` from a clean root
  checkout at that commit. CLAUDE.md forbids only production from a laptop, so this is allowed, but it is a
  manual step.
- Production: no path exists that keeps every rule. The owner chooses one: (a) wait for the release sandbox;
  (b) re-enable only the GitHub `Deploy` workflow for production runs (its `production` environment already
  has 2 protection rules), as a stopgap; or (c) explicitly allow a production deploy from the owner's machine
  through `pnpm deploy:production`, whose `productionGuard` already refuses a dirty tree or a commit not on
  `origin/main`.

### The GitHub workflows

Left in place, disabled, unchanged. Deleting them is the owner's decision (asked in the report).

## The two Node 26 failures (from PR #80's notes)

- **`e2b/jobs/src/launch.test.ts`, "a real out-of-memory abort ... is reported as such".** A real bug, not a
  Node 26 quirk. `supervise` looked for the out-of-memory marker only in the last 4,096 bytes of stderr. V8
  prints "heap out of memory" *before* a native stack trace, and that trace is longer than 4 KB on macOS (8 KB
  with Node 22.24) and on Node 26, so the job row said `killed by SIGABRT` with no `(out of memory)`. Fix: scan
  the whole stderr stream for the marker as it arrives (with a 64-byte carry for a marker split across two
  chunks); the 4 KB tail stays as it was. New tests: `e2b/jobs/src/launch.oom.test.ts` (marker before
  a long trace; marker split across two writes; no marker). The existing test is unchanged.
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
7. No change under `.github/workflows/**`, any `wrangler.jsonc` or `scripts/deploy*`.

## Out of scope

The release sandbox itself; a Workers preview in Witness; deleting the GitHub workflows; applying the config or
setting anything on Witness (owner).
