# SPEC: every GitHub reviewed advisory of 2024 onward reaches D1, without inventing CVE state

Dispatch task_47e1a62812e5, step 1. Base `main` `74e7f6b`. Numbers: `docs/evidence/ghsa-2024-gap-2026-12-18.md`.

Owner's scope (18 Dec): advisories published before 2024 are not needed.

## Problem

GitHub holds 20,753 reviewed advisories published from 2024 to 2026. Staging holds 19,674 of them, so 1,079 (5.2%)
are missing:

- 884 are withdrawn and name no CVE. The parser writes no vuln record for them, so their entry has no date.
- 195 name a CVE that no record in MTI shows: 151 cold pre-2024 CVEs, 39 reserved ids never published and 5 rejected
  ids.

## Behaviour

1. The GHSA parser profile writes a vuln record for a withdrawn advisory with no CVE (`withdrawnEntries`). Its id
   then resolves to an entry that lists the advisory as `withdrawn`. Other OSV profiles are unchanged.
2. A `github-advisory-db` advisory published 2024-01-01 or later makes its entry hot (`HOT_ADVISORY_SOURCES`,
   `isHot({ advisoryPublished })`), within these limits:
   - a GHSA-keyed entry: always, withdrawn or not;
   - a CVE-keyed entry: only when a record of the CVE is in view (a vuln record in the batch, or its cold summary),
     and never when CVE List rejected it;
   - a withdrawn GHSA never makes a CVE hot;
   - the advisory's date never becomes the entry's `published`;
   - it is a first insert: no `before`, no alert rows.
3. **Backfill:** a manual `first-load` of `github-advisory-db` at the current head, after deploy (runbook in the
   evidence §5). It writes about 1,770 rows and uses none of the GitHub API budget.

## Acceptance

- Run over every reviewed file against staging's rows, the real parser and linker put 20,558 of the 20,753
  2024-2026 advisories in D1 (`scripts/measure-ghsa-gap.test.ts`). Each of the 195 left out is accounted for: 151
  pre-2024 CVEs, 39 never-published ids, 5 rejected. On `main` the same run reproduces staging's 19,674.
- Advisories published before 2024 do not change.
- Unit tests (`(hot-advisory)` in `link.test.ts`): a GHSA naming a CVE no record shows stays cold; a cold summary
  keeps the CVE's own date; a CVE record in the batch keeps its date; a rejected CVE (in the batch, in the cold
  summary, or in D1) stays rejected and undated; a withdrawn GHSA does not heat a cold CVE; a withdrawn GHSA-only
  advisory is an entry.
- The PROOF says that nothing writes the `lookup/vuln` cold summaries, and what that breaks.
- `pnpm build` passes.
