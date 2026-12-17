#!/usr/bin/env bash
# The CI check for threat-index: every step a pull request and main must pass. `make ci` runs it, and so
# does Witness (witness/README.md). Witness runs main's copy of this file, read from GitHub, against the
# pull request's tree, so a pull request can't drop a step or change the verdict by editing it here.
#
#   scripts/ci/run.sh                  every step (what `make ci` runs)
#   scripts/ci/run.sh <step>...        only those steps: node lint no-fetch typecheck test test-workers
#
# Every step runs even after one fails, so one build reports everything that is broken. The exit code is 1
# when any step failed. Each step's output is in .witness-evidence/ci/<step>.log and the verdict in
# .witness-evidence/ci/summary.txt (the Witness preview serves both). Nothing here reads a secret, and the
# CI build is given none.
#
# TI_CI_MAIN, TI_CI_MAIN_GIT: set by the Witness bootstrap to main's commit and the bare repo it was read from,
# when this text came from main. They turn on the gate-files report: the files that decide what CI checks,
# listed when the tree differs from main. Read the report in Witness's build log: the preview is served by the
# pull request's own code.
set -uo pipefail

ALL_STEPS=(node lint no-fetch typecheck test test-workers)
# The Node major version CI, the E2B template (e2b/e2b.Dockerfile) and production run. Results on another
# major are not comparable (V8's heap sizing differs between majors), so CI refuses one.
NODE_MAJOR=22
# Files that decide what CI checks, as patterns over repo paths: the runner and its config, every package
# manifest (its scripts and install hooks run in CI), lockfile and pnpm settings, TypeScript, Vitest and Biome
# configs at any depth, and the scripts steps call. A pull request that changes one gets a human look.
GATE_PATTERN='^(Makefile|\.nvmrc|\.npmrc|\.pnpmfile\.cjs|pnpm-lock\.yaml|pnpm-workspace\.yaml|scripts/ci/.*|witness/.*|scripts/check-no-fetch\.mjs|test/workers-project\.mts|apps/web/scripts/.*)$|(^|/)(package\.json|tsconfig[^/]*\.json|vitest[^/]*\.(ts|mts|js|mjs|cjs)|biome\.jsonc?)$'

out=.witness-evidence/ci
mkdir -p "$out"
summary="$out/summary.txt"
: >"$summary"

note() { printf '%s\n' "$*" | tee -a "$summary"; }

step_cmd() {
  case "$1" in
    node) node -e "const m=+process.versions.node.split('.')[0]; console.log('node '+process.versions.node); if (m !== $NODE_MAJOR) { console.error('ti-ci: CI runs Node $NODE_MAJOR (e2b/e2b.Dockerfile, .nvmrc); this is Node '+m); process.exit(1) }" ;;
    lint) node_modules/.bin/biome check . ;;
    no-fetch) node scripts/check-no-fetch.mjs ;;
    typecheck) pnpm -r --parallel --filter '!@ti/web' exec tsc --noEmit && pnpm --filter @ti/web typecheck ;;
    test) node_modules/.bin/vitest run ;;
    test-workers) node_modules/.bin/vitest run --config vitest.workers.config.mts && pnpm --filter @ti/web test:workers ;;
    *)
      echo "ti-ci: unknown step '$1' (steps: ${ALL_STEPS[*]})" >&2
      return 2
      ;;
  esac
}

steps=("$@")
[ ${#steps[@]} -eq 0 ] && steps=("${ALL_STEPS[@]}")

commit="$(git rev-parse --verify -q 'HEAD^{commit}' 2>/dev/null || echo unknown)"
note "ti-ci: commit $commit"
if [ -n "${TI_CI_MAIN:-}" ]; then note "ti-ci: runner from main $TI_CI_MAIN"; else note "ti-ci: runner from this tree"; fi

# The gate-files report is worked out before any step runs, and the steps never see the path of main's
# repo: test code could otherwise rewrite that repo (a replace ref) or put a file back after using it.
gate_line=""
if [ -n "${TI_CI_MAIN:-}" ] && [ -n "${TI_CI_MAIN_GIT:-}" ]; then
  # "<blob>\t<path>" for every gate file on main, then for every gate file in this tree; awk lists each path
  # whose blob differs or that exists on one side only. Paths are read unquoted and split on tabs. A path git
  # would still quote (a tab, newline, quote or backslash in it) or with any character outside a plain set is
  # reported as changed whether or not it matches, so an odd name can't slip past the pattern.
  g() { /usr/bin/git -c core.quotePath=false "$@"; }
  main_list="$(GIT_NO_REPLACE_OBJECTS=1 g --no-replace-objects --git-dir="$TI_CI_MAIN_GIT" ls-tree -r "$TI_CI_MAIN" |
    awk -F'\t' -v re="$GATE_PATTERN" '{ split($1, m, " "); if ($2 ~ re) print m[3] "\t" $2 }')"
  tree_files="$(g ls-files --cached --others --exclude-standard)"
  odd="$(printf '%s\n' "$tree_files" | LC_ALL=C grep -v '^[A-Za-z0-9._/@+=,~-]*$' | tr '\n' ' ' || true)"
  tree_list="$(printf '%s\n' "$tree_files" | grep -E "$GATE_PATTERN" | sort -u |
    while IFS= read -r f; do
      if [ -f "$f" ]; then printf '%s\t%s\n' "$(/usr/bin/git hash-object --no-filters -- "$f")" "$f"; fi
    done)"
  changed="$(printf '%s\n%s\n' "$main_list" "$tree_list" | awk -F'\t' 'NF == 2 { seen[$2] = seen[$2] " " $1; n[$2]++ }
    END { for (p in n) { split(seen[p], h, " "); if (n[p] != 2 || h[1] != h[2]) print p } }' | sort | tr '\n' ' ')"
  [ -n "$odd" ] && changed="${changed}(paths with unusual characters, check by hand:) $odd"
  behind=""
  if ! /usr/bin/git cat-file -e "$TI_CI_MAIN^{commit}" 2>/dev/null; then
    behind=" (main's head is not in this checkout, so whether the branch is behind main is unknown; files changed on main since the branch point may be listed too)"
  elif ! /usr/bin/git merge-base --is-ancestor "$TI_CI_MAIN" HEAD 2>/dev/null; then
    behind=" (this tree does not contain main's head, so files changed on main since the branch point are listed too)"
  fi
  unset -f g
  if [ -n "$changed" ]; then
    gate_line="ti-ci: gate files that differ from main (a person must review these)$behind: ${changed% }"
  else
    gate_line="ti-ci: gate files: same as main"
  fi
  # Printed now, before any step runs the pull request's code, and again at the end.
  note "$gate_line"
fi
unset TI_CI_MAIN_GIT

failed=()
for s in "${steps[@]}"; do
  start=$(date +%s)
  echo "---- ti-ci step $s ----"
  if (step_cmd "$s") >"$out/$s.log" 2>&1; then r=pass; else r=FAIL; failed+=("$s"); fi
  # The log also goes to the build output, so Witness's feedback event can name the file and line.
  cat "$out/$s.log"
  note "ti-ci: step $s: $r ($(($(date +%s) - start))s)"
done

[ -n "$gate_line" ] && note "$gate_line"

if [ ${#failed[@]} -gt 0 ]; then
  note "ti-ci: FAILED: ${failed[*]}"
  exit 1
fi
note "ti-ci: all ${#steps[@]} steps passed"
