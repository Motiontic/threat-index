# PROOF: a repository advisory's link is a fix only when its text says so

Follows #105. That blind hand check measured the fix commits `github-repo-advisories` adds at strict precision
**0.750** (Wilson 95% LB **0.657**), and `GET /v1/fixes` serves them by default as `medium`. This PR tightens how
links are read from the advisory text, and how they are graded, at the root. Evidence:
`docs/evidence/repo-advisory-fix-precision-2026-12-19/`.

## Results

| Set                                                                                    | Before                              | After                                        | Correct fixes moved below medium                                          |
| -------------------------------------------------------------------------------------- | ----------------------------------- | -------------------------------------------- | ------------------------------------------------------------------------- |
| **#105's 100 rows** (same seed 2026121901, settled verdicts)                           | 75 / 100 = **0.750** [0.657, 0.825] | 72 / 75 = **0.960** [0.889, 0.986]           | 3 of 75 (References-list links, now `low`)                                |
| **Holdout**: 120 advisories not in the sample, two fresh blind judges, 78/78 agreement | ≈ 0.82 (estimated)                  | kept rows 49 / 50 = **0.980** [0.895, 0.996] | 2 of the 26 rows no longer medium (5 before the Remediation-heading rule) |
| **Bench**, 120 GHSA-only bugs                                                          | 95 exact fixes served               | 80                                           | **1** (the other 14 are wrong bench labels: both judges said N)           |

- **On the 100 rows, the 22 N rows are all gone.** The 3 companion commits (P) stay, because the advisory lists them
  under "Fix".
- **Bench.** The bench marked some links the advisory text names as something else as fixes. Examples are
  "Introduced in `132cc0a` (#700)", "main at `eb3237d`" (an affected version) and "a remaining path from PR #567".
  Both blind judges said N on 14 of the 15 the new rules stop serving.
- **The sample numbers are in-sample.** The rules were written from its failures, so the holdout is the fair
  number.
- **One rule came after the holdout.** A heading that starts with "Remediation" or "Mitigation" counts as a Fix
  heading. It was added after the holdout was judged, and the evidence README §3 says so.
  - Its first form also lifted one more row (GHSA-6whf `2bc37b1999`, under "Affected versions and remediation"),
    which both judges said was N.
  - The final form changes only 3 holdout rows, all judged Y, and nothing on the sample or the bench.

## Why 58 of the 120 bench GHSA-only bugs are not in staging

- **57 are in repos the first pass has not reached yet.** The source has had one run, 18 Dec 12:01–12:30 UTC. It
  ended `github-deferred` at the GitHub hourly cap after 97 steps, with the cursor at repo 166 of 225. The 57 bugs
  sit in 12 of the 59 repos left; 21 of them are in `siyuan-note/siyuan`. The source is `daily`, and a daily
  source is due once 23.5 hours have passed since its last success (`isDue`, `apps/collector/src/planner.ts`). The
  14:45 UTC tick on 18 Dec came under three hours after the 12:01 run, so the next run is the 14:45 UTC tick on
  19 Dec. It carries on from repo 166. The hourly continue resumes only git sources; a separate PR closes that gap.
- **1 is GHSA-rfch** (hermes-agent). Its repo was passed and the advisory handed on. It names CVE-2026-153028,
  which has no record in staging yet, so the linker's CVE-keyed rule keeps it out of D1. It loads once CVE List
  publishes the CVE. This is by design.
- **None** is off the watchlist or skipped. The bench's `siyuan-harmony` row is published in `siyuan-note/siyuan`.

- **Review follow-up (§8 of the evidence README).** A fix cue after a link now counts only when it is about the link
  ("#12 fixes", "#12, which fixed", "PR #12 (… fix)"). Before, a cue anywhere later in the sentence counted, so
  "#12 made the route public, upgrade to the patched release" read #12 as the fix. "related" is now a context cue.
  Re-run on the same inputs: the 100 rows stay at **0.960** with no row changed; the holdout serves the same
  **109** medium rows; and the bench is unchanged (78 exact, 18 with another row). One origin row
  (GHSA-3jqg, "came in with #4971") is no longer served.

## What changed

- **`packages/core/src/advisory-text.ts`.** `linkMentions` gives each PR or commit link the role its sentence gives
  it: fix, ambiguous or context. A fix cue after the link counts only when it is about the link. A bare `#N` is a PR only when its role is fix or context. `ownRepoPrs` returns fix
  PRs first and never context PRs.
- **`packages/parsers/src/github-repo-advisory.ts`.**
  - Fix links become `ref_fix`. Ambiguous links become `ref_web` or `ref_other`. Context links are dropped.
  - A fix PR merged more than 365 days before publication is ambiguous.
  - A PR from `prMerges` that the text no longer names as a PR is dropped.
- **`packages/core/src/fix-commits.ts`.** `TEXT_LINK_SOURCES`: a `github-repo-advisories` link is `medium` only
  as `ref_fix`. The one-repo rule no longer lifts it. Other sources are unchanged.
- **`packages/patterns/src/repo-advisories.ts`.**
  - It reads fix PRs first, never context PRs, and keeps `merged_at`.
  - It skips PR reads only when the text names an own-repo commit _as the fix_.
  - `RULES_VERSION = 2`: an older cursor keeps its place but forgets the per-repo marks, so every repo is listed
    once more and stored advisories are parsed again.
- **`docs/fix-commits.md`.** The repository-advisory rule.

## Testing

- `pnpm build` is clean: Biome, `tsc`, and 2,416 unit tests passed, 5 skipped. The heap messages in the log come
  from tests that crash child processes on purpose.
- **New tests:**
  - every #105 error type in `advisory-text.test.ts` ("Lookup #1", stack frame, `(#3-0)`, introduced, until, another
    GHSA's fix, Root cause heading, context over fix, Remediation and Suggested remediation headings, deployed
    revision, fenced code);
  - the parser's roles and the 365-day guard;
  - the derive's text-link rule;
  - the pattern reads only fix and ambiguous PRs;
  - an old cursor re-reads from each repo's first page and keeps its place;
  - a text of 5,000 links is read in bounded time, keeping at most 220 links;
  - a fix cue after the link counts only when it is about the link ("#12 made the route public, upgrade to the
    patched release" is not a fix; "#12 fixes", "PR #13, which fixed", "PR #16 (… GHSA fix)" are), and a
    "related" PR is context. These fail on the previous rule.
- **The re-run** (`rerun.mts`) bundles each checkout's own pattern, parser, linker and derive. The old rules
  reproduce staging's confidence for 98 of the 100 rows; the other 2 are explained in the README §2.
- **Reads only.** GitHub reads were read-only `gh api` calls. Staging D1 reads were SELECTs. Nothing was written to
  staging, and no local server or database was run.

## Risk

- **Coverage.** Fewer repository-advisory commits are served at `medium`: 106 + 3 of 131 on the holdout. The ones
  not served stay stored as `low` (`GET /v1/fixes?min_confidence=low`) or are not stored, when the text names them
  as context.
- **GitHub requests.** The `RULES_VERSION` re-pass costs about one more first pass, which is one or two daily runs
  under the GitHub cap. It reads fewer PRs than before.
- **Existing rows.** No `fix_commits` row comes from repository advisories yet (#105 §1: the in-Worker derive is
  missing). Stored `ref_other`/`ref_web` refs are already `low` under the new derive until the re-pass rewrites them.
- **Other sources.** The derive change is scoped to `TEXT_LINK_SOURCES = {github-repo-advisories}`. The rows of
  every other source get the same confidence as before; the existing `fix-commits` tests pass unchanged.
- **Sensitive paths.** None: no auth, licence gate, webhook, migration or CI file changes.

## How to revert

Revert the merge commit. The parser and pattern go back to #99's rules, and the derive goes back to the one-repo
rule. Stored `fix_refs` rows of kind `ref_fix` from repository advisories are still valid kinds, and they stay
`medium`. The pattern's `RULES_VERSION` cursor is ignored by the old code, which reads `at` and `r` as before.
No migration is involved.
