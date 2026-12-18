# PROOF: every GitHub reviewed advisory of 2024 onward reaches D1

Step 1 of dispatch task_47e1a62812e5. Spec: `SPEC.md`. Measurements: `docs/evidence/ghsa-2024-gap-2026-12-18.md`.
Branch `csakash/ghsa-2024-gap`, base `main` `74e7f6b`. Owner's scope: advisories published before 2024 are not
needed.

**Before:** GitHub holds 20,753 reviewed advisories published 2024-2026. Staging holds 19,674, so 1,079 (5.2%) are
missing:

- 884 are withdrawn and name no CVE;
- 195 name a CVE MTI has no row for (151 cold pre-2024 CVEs, 39 reserved ids never published, 5 rejected).

Each of their entries had `published = null`, so the hot-set rule never kept it. Only a CVE or vuln record set that
date, never the advisory.

**After:** a reviewed GitHub advisory of 2024 or later makes a GHSA-keyed entry hot by its own date, and a withdrawn
GHSA-only advisory gets its own record. A CVE-keyed entry is made hot by its advisory only when a record of the CVE
is in view and CVE List has not rejected it. A withdrawn GHSA never heats a CVE, and the advisory's date never
becomes a CVE's `published`. Run over all 38,644 reviewed files against staging's rows, the real parser and linker
put **20,558 of 20,753** 2024-2026 advisories in D1. The same run on `main` reproduces staging exactly, 19,674 and
each year's count.

| Published | GitHub | Staging / `main` | This branch |
| --------- | -----: | ---------------: | ----------: |
| 2024      |  3,682 |            3,463 |       3,566 |
| 2025      |  3,691 |            3,582 |       3,674 |
| 2026      | 13,380 |           12,629 |      13,318 |

**The 195 left out are correct to leave out.** Each names a CVE that no record in MTI shows, and each was checked:

- 151 name a CVE from 2006-2023: real but cold, and pre-2024 is out of scope. Without its CVE record it would show
  the advisory's date and no title or CVSS.
- 39 name a 2024-2026 id that was reserved and never published (not in cvelistV5; `CVE_RECORD_DNE` at cve.org).
- 5 name a 2024-2026 id that CVE List rejected before it was ever published. Showing them would drop the rejected
  flag that `/v1/packages` reads.

Pre-2024 counts do not change (2017-2023: 18, 27, 31, 28, 56, 422, 98).

**Nothing writes the cold summaries (`lookup/vuln/<shard>.json`).** `lookupCold` therefore answers null on staging
for every key. No code writes these shards: the plan gives them to `search-index`, which writes only `lookup/search/`
and `lookup/index/`, and staging R2 has none (`lookup/vuln/7dc.json` does not exist). The collector's and the
first-load job's linkers read them. What breaks today:

- A cold CVE promoted by KEV, a public exploit or EPSS gets only its key as title, and no summary, CVSS, CWE or
  dates. Staging has 41 such entries, all promoted by a public exploit (33 `exploit-db`, 5 `metasploit`, 3 mixed).
- The 151 pre-2024 CVEs above would load with their own data if the summaries existed.
- A rejected cold CVE can be recognised only from a CVE List record in the same batch.

This PR does not fix that; it needs its own PR (evidence §6).

Nothing was deployed, and nothing was written to staging or production. Staging was read with
`wrangler d1 execute … --remote` (SELECTs only). No local server or database was run.

**Backfill:** after deploy, the owner runs one manual `first-load` of `github-advisory-db` at the current head
(evidence §5 has the command and the check query).

- It writes about 1,770 D1 rows: 884 vulns and 884 GHSA rows. The linker also makes 301 `new_advisory` changes,
  which a first load drops. That is 0.18% of a day's first-load cap.
- It is one archive download in E2B, and uses no api.github.com requests.

**Sensitive paths (flag for a human reviewer):**

- `packages/linker/src/link.ts`, `packages/linker/src/detect.ts`: the hot-set rule decides what enters D1.

## Testing

- **Laptop:** `pnpm build` passes (Biome, check-no-fetch, `tsc` and the unit tests); the result is in the PR
  comments. Workers tests run in Witness (`make ci`), not on a laptop.
- **New tests:**
  - `packages/linker/src/link.test.ts` `(hot-advisory)` (8):
    - a 2025 GHSA naming a CVE no record shows stays cold;
    - a 2026 GHSA on a cold 2019 CVE takes the cold summary, keeps the 2019 date and writes no alert;
    - with the CVE record in the same batch, the entry keeps the record's date;
    - a CVE List rejected CVE is not made hot by a GHSA, with its record in the batch or in the cold summary;
    - a rejected CVE already in D1 stays rejected and undated when a GHSA names it;
    - a withdrawn 2025 GHSA does not heat a cold CVE;
    - a 2023 GHSA, or a 2025 advisory from another source, stays cold;
    - a withdrawn 2024 GHSA-only advisory is hot and listed as withdrawn, with no change rows.

    Against this PR's first version, the first, fourth, fifth and sixth fail.
  - `packages/parsers/test/osv.test.ts`: a withdrawn GHSA with no CVE gets a vuln record (title, date, kind `ghsa`).
    With a CVE it gets none, and a withdrawn non-GHSA OSV record still gets none.
- **Measurement:** `scripts/measure-ghsa-gap.test.ts`. It is skipped unless `GHAD_DIR` (a clone of
  `github/advisory-database`) and `GHAD_STAGING` (the staging dumps listed in the evidence) are set, and it gives
  the numbers above. With `GHAD_OUT` it writes each advisory left out, with the CVE it names.

## Risk

- **D1 growth:** about 1,770 rows once. After that, a few hot entries a day for new withdrawn GHSA-only advisories.
- **Withdrawn entries:** an entry for a withdrawn GHSA-only advisory shows the advisory with status `withdrawn`. It
  appears in search with GitHub's title, which for these usually starts with "Duplicate Advisory" or "Withdrawn".
- **No invented CVE state:** an advisory never dates a CVE, never heats a CVE no record shows, and never heats a
  rejected one.
- **No new alerts:**
  - the advisory-made hot insert sets no `before`;
  - a first load drops `new_advisory` changes;
  - in steady state, a new advisory's `new_advisory` change follows the existing rules (recent, active, with
    packages).

## How to revert

Revert this PR. Entries it added stay in D1 and are harmless. To drop them, delete `vulns` rows whose only source
is `github-advisory-db` and whose key is a withdrawn GHSA. No migration is involved.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
