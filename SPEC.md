# SPEC: a repository advisory's link is a fix only when its text says so

Dispatch task_fa9683056caf. Base `main` `b782e5c`. Follows #105, the blind hand check of the fix commits that #99
derives from `github-repo-advisories`. It measured strict precision 0.750 (Wilson 95% LB 0.657).

## Problem

#99 takes every own-repo PR an advisory's text names (any bare `#N`) and every commit link. The derive's one-repo
rule then makes them `medium`, which `GET /v1/fixes` serves by default. 25 of #105's 100 rows were not the fix:

- 5 were a `#N` that is not a PR;
- 10 were a PR named as the origin or context of the bug;
- 6 were an earlier or sibling fix;
- 3 were companion commits;
- 1 was a deploy revision.

## Behaviour

1. **Roles.** Each PR or commit link in an advisory's text gets the role its sentence gives it:
   - **fix**: fix wording before it; or fix wording after it that is about the link ("#12 fixes", "#12, which
     fixed", "PR #12 (… fix)"), never in another clause ("#12 made the route public, upgrade to the patched
     release"); or a Fix, Patches or Resolution heading, or a heading that starts with Remediation or Mitigation;
   - **context**: introduced, root cause, until, incomplete, earlier, sibling, mirror or related wording; another
     advisory's id; or a Root cause, Background or Credits heading;
   - **ambiguous**: anything else.

   Context wins over fix for a link named twice. (`linkMentions`, `packages/core/src/advisory-text.ts`)
2. **Bare `#N`.** It is a PR only when its role is fix or context.
3. **GitHub confirms the PR.** A PR is used only when GitHub's pulls API for the same repo shows it merged. The
   pattern reads fix PRs first, never context PRs, and keeps `merged_at`.
4. **What the parser stores.**
   - Fix links become `ref_fix`. Ambiguous links become `ref_web` or `ref_other`. Context links are not stored.
   - A fix PR merged more than 365 days before publication is ambiguous.
5. **The derive.** A `github-repo-advisories` link is `medium` only as `ref_fix`. The one-repo rule no longer lifts
   it, so `/v1/fixes` never serves an ambiguous one.
6. **Stored advisories are parsed again.** `RULES_VERSION = 2` makes the pattern list every repo once more, so
   stored advisories are parsed again under these rules. The current pass keeps its place.

## Acceptance

- The same 100 rows (seed 2026121901, #105's settled verdicts) are re-run on the new rules. The report gives
  precision before and after and the number of correct fixes lost.
- The rules are also measured on a blind holdout they were not tuned on, with two blind judges.
- The report explains, with numbers, why 58 of the bench's 120 GHSA-only bugs are not in staging.
- `pnpm build` is clean. No deploy, no merge, no local server or database.
