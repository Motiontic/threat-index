# Witness setup for threat-index

Witness is this repo's CI. It builds every pull request, and `main` through `witness base-deploy`, in a fresh
E2B sandbox with Node 22. Nothing in this setup deploys: deploys are in [`docs/deploy.md`](../docs/deploy.md).
The GitHub workflows (`.github/workflows/`) are kept as a dormant fallback: disabled, and running the same
`make ci`, so they can be switched back on. On Actions, though, `make ci` runs the PR's own `scripts/ci/run.sh`:
there is no copy from `main` and no gate-files report, so a PR can change its own check.

## Apply the config

```sh
witness config set --file witness/threat-index.config.json
```

Witness builds from the config stored on its server (`witness config get`), not from this file. After a
merge that changes this file, the owner loads `main`'s copy with the command above (add
`--base-version <current>` when Witness asks for it). A pull request's edit to it changes no build.

One service, `ti-ci`, on port 8000, public and primary:

- **install:** `pnpm install --frozen-lockfile`.
- **COREPACK prefix:** install, build and start begin with `export COREPACK_HOME="$HOME/.cache/corepack" COREPACK_ENABLE_DOWNLOAD_PROMPT=0;` because the sandbox's corepack home `/opt/corepack` is read-only and holds only pnpm 10.10.0, so corepack can't download the pinned pnpm 10.34.9 there.
- **build:** the bootstrap below, which runs `make ci`'s steps (`scripts/ci/run.sh`) as they are on `main`.
- **start:** `node scripts/ci/serve-report.mjs` (a branch from before it existed gets a stub that answers `ok`
  on every path, so it still boots). The preview shows the CI summary at `/` and each step's log at
  `/logs/<step>` (`node`, `lint`, `no-fetch`, `typecheck`, `test`, `test-workers`). A failed build never
  boots, so the preview only exists for a green build; the failure is the `witness/deploy` check and the
  event Witness posts on the PR. The preview is a convenience, not evidence: it is served by the pull
  request's own code, which can change what it shows. The verdict is the build log and the check.
- **health:** `/health`. Routes checked: `/health`, `/`.

No secrets, no `buildSecrets`, no database branch, no migrations. The CI build must never be given a
deploy credential: every secret a build gets is readable by the pull request's own code (its install scripts
and tests run in the same build).

## The gate can't be weakened by the PR it checks

`make ci` is the PR's own `Makefile` and `run.sh`, so on its own a PR could turn either into a pass. The build
command, which is stored on Witness, therefore does this before anything else:

1. In a shell with `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1` and absolute paths, it fetches `main`
   from `https://github.com/Motiontic/threat-index.git` into a new bare repo outside the PR's checkout, never
   through the PR's `.git` (a changed remote or `insteadOf` rule changes nothing). The repo is public, so no
   token is needed.
2. It reads `scripts/ci/run.sh` from that `main` and runs the text from memory (`bash -c`), with `TI_CI_MAIN`
   set to `main`'s commit. So `main` decides which steps run and what the verdict is.
3. **Bootstrap:** while `main` has no `scripts/ci/run.sh` (until the PR that adds it merges), it prints
   `ti-ci: BOOTSTRAP: ...` and runs the branch's copy.

The steps still run the PR's own tools and tests (its `biome.json`, Vitest and TypeScript configs, every
`package.json`'s scripts and install hooks); that is what CI checks. `main`'s runner compares every file that
decides what CI checks (`GATE_PATTERN` in `run.sh`: the runner, `witness/`, every `package.json`, `tsconfig*.json`,
`vitest*` and `biome.json` at any depth, the lockfile and pnpm settings, and the scripts the steps call) with
`main`. It does this before any step runs, and the steps never see where `main`'s copy is, so test code can't
rewrite the answer. The result is printed in the build log before the first step and again at the end:
`ti-ci: gate files that differ from main (a person must review these): ...`. A reviewer reads that line in the
Witness build log, not on the preview (`REVIEW.md`). When the branch is behind `main`, the line says so, because
files changed on `main` since the branch point are listed too.

What this does and doesn't hold against: a PR can't change the runner or the step list by editing them, and a
change to anything that configures CI is shown to the reviewer. It does not hold against a deliberately
malicious PR: the PR's install scripts run in the same sandbox before the build, and could tamper with the tools
the build uses. Only a person's review catches that, which is why the line above exists.

## Building main

A push to `main` does not build anything in Witness. After each merge, build `main`'s head:

```sh
witness base-deploy --project MTI          # prints the deployment id, MTI-<n>
witness wait --deployment MTI-<n> --json   # exit 0: green; exit 1: the event says what failed
```

`MTI-<n>` (the id `base-deploy` printed) green for `main`'s head is "CI passed on main", which a staging deploy needs (`docs/deploy.md`).

## Running the check yourself

`make ci` needs the Workers runtime, so it runs in Witness or a loop sandbox (`TI_LOOP_SANDBOX=1`), never on a
laptop. On a laptop, `pnpm build` is the quick gate, and `bash scripts/ci/run.sh node lint no-fetch typecheck
test` runs the laptop-safe steps. CI refuses any Node major other than 22 (`.nvmrc`): V8's heap sizing differs
between majors, so a result on another Node says nothing about the E2B template's Node 22.

## Secrets

None. If a future step needs one, list it in `buildSecrets`, and assume any pull request can read it.
