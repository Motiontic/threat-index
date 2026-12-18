# SPEC: every GitHub reviewed advisory of 2024 onward reaches D1

Dispatch task_47e1a62812e5, step 1. Base `main` `583a006`. Numbers: `docs/evidence/ghsa-2024-gap-2026-12-18.md`.

Owner's scope (18 Dec): advisories published before 2024 are not needed.

## Problem

GitHub holds 20,753 reviewed advisories published from 2024 to 2026. Staging holds 19,674 of them, so 1,079 (5.2%)
are missing. Each missing advisory's entry has no `published` date, and the hot-set rule needs one:

- 884 are withdrawn and name no CVE. The parser writes no vuln record for them.
- 195 name a CVE that MTI holds no row for: cold pre-2024 CVEs (151), reserved ids never published (39) and rejected
  ids (5).

## Behaviour

1. A `github-advisory-db` advisory counts for the hot-set rule by its own `published`
   (`HOT_ADVISORY_SOURCES`, `isHot({ advisoryPublished })`). When the earliest such advisory on an entry is from
   2024-01-01 or later, the entry is hot.
   - An entry not in D1 takes the cold summary (`lookupCold`), as a promotion does. It is still a first insert: it
     sets no `before` and writes no alert rows.
   - If no record dates the entry, it takes that advisory's `published`.
   - Older advisories, and advisories from other sources, change nothing.
2. The GHSA parser profile writes a vuln record for a withdrawn advisory with no CVE (`withdrawnEntries`). Its id
   then resolves to an entry that lists the advisory as `withdrawn`. Other OSV profiles are unchanged.
3. **Backfill:** a manual `first-load` of `github-advisory-db` at the current head, after deploy (runbook in the
   evidence §5). It writes about 2,350 rows, which fits in one day's first-load cap and uses none of the GitHub API
   budget.

## Acceptance

- Run over every reviewed file against staging's rows, the real parser and linker put all 2024-2026 advisories in
  D1, within 0.5% of GitHub's count (`scripts/measure-ghsa-gap.test.ts`). On `main` the same run reproduces
  staging's 19,674.
- Advisories published before 2024 do not change.
- Unit tests:
  - a 2025 GHSA on a CVE with no row is hot and dated by the advisory;
  - a 2026 GHSA on a cold 2019 CVE takes the summary and writes no alert;
  - a 2023 GHSA, or a 2025 advisory from another source, stays cold;
  - a withdrawn GHSA-only advisory gets a vuln record and an entry.
- `pnpm build` passes.
