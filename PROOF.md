# PROOF: stop rewriting rows D1 already holds (Ubuntu ranges, CVE List ADP rows)

Staging wrote about 2.0 M D1 units on 18 Dec 2026 (PR #100 §9). Two of the writers were bugs:

- **Ubuntu.** Every package range was re-sent whenever a record changed.
- **CVE List.** A re-sent archive load was metered in full, though D1 changed nothing.

This PR stops both. The first PR of two: the second, #102, makes update jobs stop short at the package cap instead of
dropping package rows (see Risk).

## Before and after, on real feed records

| Case                                                                                         | Before: rows / meter units         | After: rows / meter units                   |
| -------------------------------------------------------------------------------------------- | ---------------------------------- | ------------------------------------------- |
| Ubuntu 09:00 tail: the 858 records as republished on 18 Dec, against their previous versions | 170,003 / 678,296                  | **899 / 1,880**                             |
| The same 858 records read again with a newer `modified`                                      | 170,003 / 678,296                  | **858 / 1,716** (only `package_advisories`) |
| CVE List archive sent a second time: 1,765 real cvelistV5 files (4,409 records)              | 1,730 / 1,730 (all `vulnrichment`) | **0 / 0**                                   |

- **Ubuntu fixtures.** The 858 records came from the OSV bucket on 18 Dec, exactly the lines past the cursor the
  06:24 job left (`2026-12-18T00:51:44Z`). Their previous versions came from `canonical/ubuntu-security-notices` at
  `10325146`, the commit before Ubuntu's 00:14 "Convert CVE to OSV".
- **Ubuntu result.** Of 169,145 ranges, 41 changed. Staging recorded 173,129 written and a meter rise of 583,422 for
  that run.
- **CVE List result.** 98% of the files re-send an ADP row. That matches staging's 06:10 load: 240,155 rows sent,
  240,053 `vulnrichment` rows, and a meter rise of 242,393.
- **Expected effect on 18 Dec.** About 0.58 M units (Ubuntu 09:00) plus about 0.24 M (CVE List 06:10) would not
  have been written or metered.

## Why it happened

- **Ubuntu.** `affected` has no version column, so its rule is a plain upsert, and `packageWrites` sent every range
  of a record whose `modified` moved. It ran in the Worker because five `big-file` jobs had drained a backlog from
  24 Nov at 10,000 lines each. Each job set the cursor where it stopped, and the 858-line tail fitted the 4-range
  scan. The 4-range rule stays (coordinator: option A).
- **CVE List.** Both archive loads came from the git fallback, not from a lost cursor:
  - 00:00: "more than 300 files changed between 14ddbf8 and 5e54f8e".
  - 06:00: "981f43d has more than 2950 files".

  The sandbox can't read `vulnrichment`, so every load sends one ADP row per CVE. At 00:26 that filled a
  near-empty table (240,507 rows now; 33 with `fetched_at` before 18 Dec). At 06:10 it was the same rows again.

## What changed

- `packages/core/src/affected-row.ts`: `affectedUnchanged` and `affectedKeyOf`. NULL and missing values are the
  same; a missing `introduced` counts as its default `'0'`.
- `packages/linker/src/affected.ts`: `packageWrites` drops an `affected` upsert equal to the stored row. The Worker
  already read the record's stored ranges with `SELECT *`, so this needs no extra read. Deletes and the
  `package_advisories` row are unchanged.
- `packages/db/src/no-op.ts` and `apps/loader/src/consume.ts`: before `writeRows`, the loader reads what a chunk
  needs and drops no-op upserts:
  - `vulnrichment` and `cpe_products`: stored version the same or newer, exactly the upsert's own `WHERE`.
  - `affected`: equal values.

  It reads once per database, with at most 100 parameters a statement. `load_ok` logs `sent` and `unchanged` when
  it dropped anything. A missing binding writes everything, as before.

## Package rows that update jobs dropped (measured, not yet recovered)

`first-load.ts` drops all of an update job's package rows when they come to more than `UPDATE_PACKAGE_WRITE_CAP`
(200,000 units, counted before any diff). Archive loads drop them always. Job logs are not kept, so I measured from
the data:

- every package-source `big-file` job's lake part (`lake/records/<source>/2026/part-<job>*.parquet`),
- against `package_advisories` in staging D1 (read-only),
- a record counts as lost if its newest copy in a job has packages, and its stored row is missing or older.

| Source                     | Update jobs                           | Jobs that dropped                           | Records lost now: stale / missing |
| -------------------------- | ------------------------------------- | ------------------------------------------- | --------------------------------- |
| **ubuntu**                 | 8                                     | 7 (1.4 M–5.9 M units each, before any diff) | **1,769 / 52,060**                |
| github-advisory-db         | 17 (archive)                          | 17                                          | 4 / 68                            |
| cve-list                   | 29 (archive; newest one read in full) | 29                                          | 17 / 0                            |
| debian                     | 7                                     | 0                                           | 0 / 0                             |
| osv                        | 61                                    | 0                                           | 0 / 0                             |
| openssf-malicious-packages | 2 (archive)                           | 2                                           | 0 / 0 (the backfill covered them) |

**Ubuntu by job.** The table counts each record once, under its newest job:

| Job         | Stale | Missing |
| ----------- | ----- | ------- |
| `01M8H0DN…` | 0     | 870     |
| `01M8HAQ8…` | 0     | 4,151   |
| `01MA2JJG…` | 0     | 9,975   |
| `01MA2WW3…` | 0     | 9,986   |
| `01MA375P…` | 551   | 9,076   |
| `01MA3HF8…` | 1,010 | 8,346   |
| `01MA3VRV…` | 208   | 9,656   |

The affected-backfill for Ubuntu stopped on 30 Nov at `UBUNTU-CVE-2020-12653` (`done: false`) and was never
restarted. Recovery comes after the second PR (see Risk).

## Testing

- `pnpm build` (Biome, check-no-fetch, `tsc`, unit tests): green, 2,361 passed, 5 skipped (rebased on `adf49bf`, #103). Biome now also formats this file (`make ci` failed on it before).
- **Fail on the old code.** With `packages/linker/src/affected.ts` reverted, five tests in `affected.test.ts` fail:
  - the real Ubuntu pair (`fixtures/ubuntu/UBUNTU-CVE-2023-51714{.before,}.json`): the old code sent 7 ranges where
    1 changed;
  - a re-read that sends only `package_advisories`;
  - a range read back from D1 with NULLs;
  - one changed range;
  - the updated delete case.

  They pass with the fix.
- `packages/db/src/no-op.test.ts`:
  - version and value rules; deletes never dropped;
  - a key the chunk carries twice, or also deletes (an `affected` delete by record guards all its ranges), is never
    dropped, so rows still apply in order; these two tests fail on the first version of the filter;
  - statements stay at 100 parameters or fewer;
  - `VERSION_CHECKED` tables really are `newer` with no guard or raise-on-tie;
  - a fake D1 shows one batch per database.
- `apps/collector/test/resend-no-op.test.ts`: the real CVE-2024-3400 record, linked as a sandbox does twice. The
  second pass sends only its `vulnrichment` row, which the filter drops. A newer ADP `dateUpdated` still loads.
- Workers test, Witness only (`apps/loader/test/consume.workers.test.ts`):
  - a second copy of a chunk writes and meters nothing and logs `unchanged`;
  - a newer ADP row and a changed range still load.
- The measurement harnesses and the 578 MB of Ubuntu records stay out of the repo; the method is above.

## Risk

- **Reads.** The loader now reads before each chunk with `vulnrichment`, `cpe_products` or `affected` upserts: at
  most 5 statements for a 500-row chunk, or 10 for records. D1 reads cost far less than the writes they save.
- **Races.** Versions only grow, so a row judged a no-op stays one. An `affected` row that changes between the read
  and the write is still sent on the next record update.
- **Not fixed here.** Update jobs still drop package rows over the cap; 53,829 Ubuntu records have stale or missing
  package data now (table above). #102 makes those jobs stop short with the cursor at the last whole
  record; recovery runs after it is deployed. The CVE List narrowing (#100 open item 1) is unchanged.
- No migration, no new route, no secret.

## How to revert

Revert this PR's merge commit. Writes go back to re-sending unchanged rows, with no data change.
