# `make ci` is the full check every pull request and main must pass. Witness runs it (witness/README.md);
# the steps live in scripts/ci/run.sh. It needs the Workers runtime, so run it in Witness or a loop sandbox,
# never on a laptop: there, `pnpm build` is the quick gate.
.PHONY: ci

ci:
	pnpm install --frozen-lockfile
	bash scripts/ci/run.sh
