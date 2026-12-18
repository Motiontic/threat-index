# PROOF: every GitHub reviewed advisory of 2024 onward reaches D1

Step 1 of dispatch task_47e1a62812e5. Spec: `SPEC.md`. Measurements: `docs/evidence/ghsa-2024-gap-2026-12-18.md`.
Branch `csakash/ghsa-2024-gap`, base `main` `583a006`. Owner's scope: advisories published before 2024 are not
needed.

**Before:** GitHub holds 20,753 reviewed advisories published 2024-2026. Staging holds 19,674, so 1,079 (5.2%) are
missing:

- 884 are withdrawn and name no CVE;
- 195 name a CVE MTI has no row for (151 cold pre-2024 CVEs, 39 reserved ids never published, 5 rejected).

Each of their entries had `published = null`, so the hot-set rule never kept it. Only a CVE or vuln record set that
date, never the advisory.

**After:** a reviewed GitHub advisory of 2024 or later makes its entry hot by its own date. A withdrawn GHSA-only
advisory gets its own record. Run over all 38,644 reviewed files against staging's rows, the real parser and linker
put **20,753 of 20,753** 2024-2026 advisories in D1 (gap 0.00%). The same run on `main` reproduces staging exactly,
19,674 and each year's count.

| Published | GitHub | Staging / `main` | This branch |
| --------- | -----: | ---------------: | ----------: |
| 2024      |  3,682 |            3,463 |       3,682 |
| 2025      |  3,691 |            3,582 |       3,691 |
| 2026      | 13,380 |           12,629 |      13,380 |

Pre-2024 counts do not change (2017-2023: 18, 27, 31, 28, 56, 422, 98).

Nothing was deployed, and nothing was written to staging or production. Staging was read with
`wrangler d1 execute … --remote` (SELECTs only). No local server or database was run.

**Backfill:** after deploy, the owner runs one manual `first-load` of `github-advisory-db` at the current head
(evidence §5 has the command and the check query).

- It writes about 2,350 D1 rows: 1,079 vulns, 1,079 GHSA rows and 195 aliases. That is 0.24% of a day's first-load
  cap.
- It is one archive download in E2B, and uses no api.github.com requests.

**Sensitive paths (flag for a human reviewer):**

- `packages/linker/src/link.ts`, `packages/linker/src/detect.ts`: the hot-set rule decides what enters D1.

## Testing

- **Laptop:** `pnpm build` passes (Biome, check-no-fetch, `tsc` and the unit tests); the result is in the PR
  comments. Workers tests run in Witness (`make ci`), not on a laptop.
- **New tests:**
  - `packages/linker/src/link.test.ts` `(hot-advisory)`:
    - a 2025 GHSA on a CVE with no row and no CVE record is hot, keyed by the CVE, dated by the advisory, with its
      alias;
    - a 2026 GHSA on a cold 2019 CVE takes the cold summary (title, CVSS, 2019 date) and writes no alert;
    - a 2023 GHSA, or a 2025 `osv` advisory, on a cold CVE stays cold with no cold lookup;
    - a withdrawn 2024 GHSA-only advisory is hot and listed as withdrawn, with no change rows.

    The first two fail on `main`.
  - `packages/parsers/test/osv.test.ts`: a withdrawn GHSA with no CVE gets a vuln record (title, date, kind `ghsa`).
    With a CVE it gets none, and a withdrawn non-GHSA OSV record still gets none.
- **Measurement:** `scripts/measure-ghsa-gap.test.ts`. It is skipped unless `GHAD_DIR` and `GHAD_STAGING` are set,
  and it gives the numbers above.

## Risk

- **D1 growth:** about 2,350 rows once. After that, a few hot entries a day for new reviewed advisories naming an old
  or reserved CVE.
- **Pre-2024 CVEs:** a pre-2024 CVE named by a 2024+ reviewed advisory (151 today) now has a D1 entry. It is filled
  from the cold summary, and its own date stays.
- **Withdrawn entries:** an entry for a withdrawn GHSA-only advisory shows the advisory with status `withdrawn`. It
  appears in search with GitHub's title, which for these usually starts with "Duplicate Advisory" or "Withdrawn".
- **No new alerts:**
  - the advisory-made hot insert sets no `before`;
  - a first load drops `new_advisory` changes;
  - in steady state, a new advisory's `new_advisory` change follows the existing rules (recent, active, with
    packages).

## How to revert

Revert this PR. Entries it added stay in D1 and are harmless. To drop them, delete `vulns` rows whose only source
is `github-advisory-db` and whose key is a CVE or a withdrawn GHSA. No migration is involved.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
