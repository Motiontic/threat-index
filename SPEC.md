# SPEC: stop rewriting rows D1 already holds (Ubuntu ranges, CVE List ADP rows)

Dispatch task_05aba1a8c57d. Base `main` `4552d40`. Evidence: PR #100 §9 (`docs/evidence/staging-2026-12-18b/`).

## Problem

On 18 Dec 2026 staging wrote about 2.0 M D1 units against the 1 M first-load cap. Two writers looked like bugs:

1. **Ubuntu's 09:00 run** wrote 173,129 rows (the meter rose 583,422) for 858 records, in the Worker.
2. **CVE List's archive loads** sent 269,677 rows at 00:26 and 240,155 at 06:10.

## Causes (measured)

1. `affected` has no version column, so its write rule is a plain upsert. `packageWrites` re-sent every range of a
   record whenever its `modified` moved. Ubuntu republished 858 kernel-heavy records at 00:51–00:58 on 18 Dec. Against
   their previous versions (canonical/ubuntu-security-notices at `10325146`), 41 of their 169,145 ranges changed.
   The run was inline because five `big-file` jobs had drained a backlog from 24 Nov at 10,000 lines each, and the
   858-line tail fitted the 4-range scan. The coordinator kept that rule (option A).
2. A sandbox cannot read `vulnrichment`, so an archive load sends one CISA-ADP row per CVE (240,053 such rows in
   staging, `fetched_at` 18 Dec 00:xx). The 00:26 load inserted them into a near-empty table (real data). The 06:10
   load sent the same 240,155 rows again; D1's newer-wins `WHERE` skipped them, but `writeRows` metered every one.
   Both archive loads came from the git fallback (a >300-file range at 00:00; a 2,950+-file commit at 06:00), not
   from a lost cursor.

## Behaviour

1. `packageWrites` leaves out an `affected` upsert whose stored row (same key) has the same values
   (`affectedUnchanged`, `@ti/core/affected-row`). Deletes and the `package_advisories` row are unchanged.
2. The loader drops no-op upserts from a job chunk before `writeRows` plans and meters it (`@ti/db/no-op`):
   - `vulnrichment`, `cpe_products`: the stored version is the same or newer (exactly the upsert's own `WHERE`).
   - `affected`: the stored row has the same values.
   Stored rows are read in one batch per database (≤ 100 parameters a statement). Deletes always go through.
   `load_ok` logs `sent` and `unchanged` (counts by table) when it dropped anything.

## Out of scope (follow-ups)

- **Stop short instead of dropping package rows** (coordinator's half of option C): update jobs drop every package
  row over `UPDATE_PACKAGE_WRITE_CAP`. Second PR, right after this one.
- Recovering the package rows those jobs dropped (counts in PROOF), after the second PR is deployed.
- CVE List's narrowing (#100 open item 1): a >250-commit range or a big commit still goes to the archive. With this
  change a re-sent archive costs about nothing in the meter, but it still downloads.
