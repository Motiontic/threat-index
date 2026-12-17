# Fresh-context review, round 2 (fix commit 4159e15)

Read-only reviewer subagent over `git diff 6afbd4c 4159e15`: **no blocking findings**. Every fix claimed in
`review-1.md` and `security-review.md` does what it says. No regressions found.

What it checked:

- `epss-diff.test.ts` passes 10/10.
- `tsc` is clean for `apps/collector`, which includes the Workers tests (they were not run).
- The header regexes accept real FIRST headers from 2022 to 2026 (`Z` and `+0000`).
- The state marker sits inside the epss-diff write prefix and outside the year folders that lake readers list.
- The `ops.ts` bare-column MAX() and the job-vs-run rule match `source-runs.ts`.
- `full` gating is correct, and `MAX_POINTS` 61 matches what the API sends.

Non-blocking:

1. The `entries.ts` legacy fallback could never show, because `epss` was only looked up in `displayFor` when an
   `epss` row existed. It failed closed and the column is always NULL. **Fixed**: `epss` is looked up whenever
   either value exists, and it is credited whenever the shown score is non-null.
2. The job's `model_version` pattern was looser than MCP's, so MCP could drop a model the API shows. **Fixed**: the
   job now uses MCP's pattern.
3. No Workers entry test for "visible but not `full`" (score shown, detail blocks omitted). **Not added**: Workers
   tests can't run on this Mac, and an unrun test isn't evidence. Left for CI or a loop sandbox follow-up.
