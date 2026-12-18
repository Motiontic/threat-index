# PROOF: update jobs stop short at the package cap instead of dropping package rows

Second of two PRs. The first is #101, which drops no-op writes in the linker and the loader. Coordinator's decision:
keep Ubuntu's 4-range rule (no inline item limit), and stop dropping package rows over `UPDATE_PACKAGE_WRITE_CAP`.

## What it fixes

- **Before.** A change-list update whose package rows came to more than 200,000 meter units dropped all of them.
  The units were counted in the sandbox, before any diff.
- **After.** The update stops short at the cap, at a whole list line. The cursor stays there and the next run
  carries on, so no package row is dropped.

What the drops cost, measured from every package-source update job's lake part
(`lake/records/<source>/2026/part-<job>*.parquet`) against `package_advisories` in staging D1 (read-only, 18 Dec):

| Source | Update jobs | Jobs that dropped | Records lost now: stale / missing |
| --- | --- | --- | --- |
| **ubuntu** (change list) | 8 | 7 (1.4 M–5.9 M units each, before any diff) | **1,769 / 52,060** |
| github-advisory-db (archive) | 17 | 17 | 4 / 68 |
| cve-list (archive; newest load read in full) | 29 | 29 | 17 / 0 |
| debian (change list) | 7 | 0 | 0 / 0 |
| osv (change list) | 61 | 0 | 0 / 0 |
| openssf-malicious-packages (archive) | 2 | 2 | 0 / 0 (the backfill covered them) |

- A record counts as lost when its newest copy in a job has packages, and its stored `package_advisories` row is
  missing or older.
- Ubuntu's affected-backfill also stopped on 30 Nov at `UBUNTU-CVE-2020-12653` (`done: false`) and was never
  restarted. Those records sit in the lake parts as well, so one backfill run covers both gaps.

## What changed

`e2b/jobs/src/jobs/first-load.ts`:

- **`packageUnitsOf(records)`.** The units a document's records send from a sandbox: every range, the
  `package_advisories` row and the `fix_refs` rows, as `link` builds them with no stored rows.
- **`fetchUntilPackageCap`.** For a change-list update it:
  - fetches the window in list order, 200 lines at a time, so it stops fetching at the cap;
  - feeds documents until the next one would pass the cap, always taking the first;
  - passes over oversize lines;
  - returns the last line it took.

  That line becomes the manifest cursor (`reached`), the same partial cursor ti-api already checks for `big-file`.
  `package units` is logged with units, lines, cap, stoppedShort and reached.
- **No drop for change lists.** `processBatch` never drops a change-list update's package rows. First loads and
  archive updates behave as before.

## Testing

- `pnpm build`: green, 2,312 passed, 5 skipped.
- `e2b/jobs/src/load-shapes.test.ts`:
  - **400 documents of 802 units.** The update takes 249 (199,698 units). Its manifest cursor is the 249th line in
    list order, all 249 × 201 package rows are in the inbox, and nothing is "left to the backfill". The old code
    dropped every package row; that test, "an update over 200,000 units drops them", is replaced.
  - **The next run, from that cursor,** takes the other 151 and sends no partial cursor.
  - **`fetchUntilPackageCap` with a small cap.** It stops before the line that would pass, takes the first even
    over the cap, steps over an oversize line, and gives no cursor when everything fits.
  - Unchanged and still passing: first-load and archive updates leave package rows to the backfill; a small
    change-list update keeps them.

## Risk

- **Ubuntu throughput.** Ubuntu kernel records send about 600 units each before the diff, so a stopped-short job
  takes about 330 of them. A 10,000-line burst then takes several 3-hour cycles, where it used to take one and
  lose the data. With #101 the loader writes only the ranges that changed, so the meter rises far less than the
  cap. If the lag matters, raise `UPDATE_PACKAGE_WRITE_CAP` for updates now that #101 diffs at the loader, or do
  the follow-up below.
- **Fetching.** Fetching in slices of 200 adds a short pause per slice (the 8-in-flight pool drains). The total
  number of requests and the rate limit are unchanged.
- **Archive updates still leave package rows to the backfill.** They have no line to stop at. Follow-up: the
  sandbox reads stored `package_advisories`, so unchanged records send nothing and the cap counts real changes.

## Recovery, after #101 and this PR are deployed

Not run: it needs the deploys. Planned order, each with counts before and after (method above):

1. **Ubuntu.** Continue the affected-backfill (`POST /internal/jobs { kind: 'affected-backfill', reason }`, one run
   per UTC day, 600,000 units a day). Its Ubuntu state resumes after `UBUNTU-CVE-2020-12653`, and the lake parts of
   the 7 dropping jobs are in its input. With #101 the loader drops ranges that are already stored, so the meter
   counts only real rows. Expect several days for about 52,000 records, many of them kernel records.
2. **GHSA (72 records) and CVE List (17 records).** Their backfill state is `done`. Re-open them by setting
   `completedAt` before the newest lake part (the runbook in `affected-backfill.ts`), or wait for each record's next
   change in the Worker.
3. Re-measure: stale and missing should fall to the records changed upstream since.

## How to revert

Revert this PR's merge commit. Update jobs go back to dropping package rows past the cap.
