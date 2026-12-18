# PROOF: update jobs stop short at the package cap; dropped package rows are tracked and recovered

Second of two PRs. The first is #101, which drops no-op writes in the linker and the loader. Coordinator's decision:
keep Ubuntu's 4-range rule (no inline item limit), and stop dropping package rows over `UPDATE_PACKAGE_WRITE_CAP`.

## What it fixes

- **Before.** A change-list update whose package rows came to more than 200,000 meter units dropped all of them.
  The units were counted in the sandbox, before any diff.
- **After.** The update stops short at the cap, at a whole list line. The cursor stays there and the next run
  carries on, so no package row is dropped.

What the drops cost, measured from every package-source update job's lake part
(`lake/records/<source>/2026/part-<job>*.parquet`) against `package_advisories` in staging D1 (read-only, 18 Dec):

| Source                                       | Update jobs | Jobs that dropped                           | Records lost now: stale / missing |
| -------------------------------------------- | ----------- | ------------------------------------------- | --------------------------------- |
| **ubuntu** (change list)                     | 8           | 7 (205 k–5.9 M units each, before any diff) | **1,769 / 52,060**                |
| github-advisory-db (archive)                 | 17          | 17                                          | 4 / 68                            |
| cve-list (archive; newest load read in full) | 29          | 29                                          | 17 / 0                            |
| debian (change list)                         | 7           | 0                                           | 0 / 0                             |
| osv (change list)                            | 61          | 0                                           | 0 / 0                             |
| openssf-malicious-packages (archive)         | 2           | 2                                           | 0 / 0 (the backfill covered them) |

- A record counts as lost when its newest copy in a job has packages, and its stored `package_advisories` row is
  missing or older.
- The id lists behind these counts (`<id> <job> stale|missing`) are kept outside the repo. The recovery pass's dry
  run, run locally on the same snapshot, gives the same lists (Testing).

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
  archive updates still leave them out, but now they say so: `jobs/<id>/package-drop.json`.

Tracking (review of 18 Dec: archive drops must not be lost silently):

- **`apps/api/src/routes/internal-jobs.ts`, complete.** When a `first-load` or `big-file` job wrote
  `package-drop.json`, ti-api writes `lake/state/affected-backfill/pending/<source>/<job>.json`. The key and contents
  come from the job row, not the sandbox. The marker is written before any chunk is queued, so a failed write fails
  the call, the job retries it, and nothing is queued without its marker.
- **`apps/collector/src/daily-jobs.ts`.** The 02:30 cron starts `affected-backfill { only: 'recover' }` (one
  `requestId` per day) while any marker exists, and skips it otherwise.

Recovery pass (`e2b/jobs/src/jobs/affected-recover.ts`, `{ only: 'recover', jobs?, dryRun? }`):

- **Input.** The pending jobs: markers, plus `jobs: { <source>: [<job id>] }` in the request for drops from before
  markers existed. A write run turns requested jobs into markers too, so the cron carries on from there.
- **Exactly those records, from the start.** It reads only the lake rows those jobs wrote (newest copy per record
  among them) and keeps no cursor. Each record is checked against the source's stored `package_advisories`:
  - `missing`: it has packages and no stored row;
  - `stale`: the stored row is older, or its malicious flag differs;
  - `current`: nothing to send.
- **Whole records, with deletes.** A missing or stale record goes out through `packageWrites` with its stored ranges.
  That sends every range, a delete for each stored range the record no longer has (all of them for a withdrawn
  record), then the `package_advisories` row. The main pass passed no stored ranges, so it never deleted. One
  record never spans two chunks.
- **Idempotent.** Every run recomputes from D1. A record once loaded is `current`, so a rerun sends nothing twice.
  A source's markers are removed only by a run that finds nothing missing or stale for it. A run that stopped at
  the cap, or whose chunks failed to load, is therefore picked up by the next run.
- **Cap.** Per environment: ti-api's `AFFECTED_RECOVER_DAILY_CAP` var, which it stamps into each recover request
  (a caller cannot set it). Unset is 600,000; a bad value, or one above the watchdog line (1,280,000), falls back to
  600,000 and logs `recover_cap_invalid`. The owner's decision is about 1,000,000 a day
  (`TI_AFFECTED_RECOVER_DAILY_CAP[_STAGING]=1000000`, docs/deploy.md).
- **One budget for all three passes.** The main, malicious and recovery passes each read the other two's state and
  count their writes today against their own cap. Before the re-review the main and malicious passes did not read
  `recover.json`, so a pass started by hand after the 02:30 recovery got a full 600k of its own (about 1.2 M a day).
- **Watchdog line.** ti-api also stamps today's D1 meter as the job starts. The pass sends at most
  `1,280,000 - 200,000 - meter`, leaving 200,000 for the rest of the day's steady writes, which are never stopped.
  On a quiet day (meter about 50,000 at 02:30) that is 1,030,000, so a 1,000,000 cap runs in full; on a day the
  fills already used the meter, the pass sends less, or nothing. `counts.json` shows `meterAtStart` and
  `watchdogRoom`.
- **Stuck sources.** A source that still has work after 30 write runs in a row logs `recovery not converging` each
  night (Ubuntu needs about 14 at 1,000,000). The count resets when a run finds the source done.
- **Lake reads.** It downloads only the pending jobs' lake parts (load jobs name them `part-<job id>[-p<n>]`), not
  the source's whole lake.
- **Dry run.** Writes only `jobs/<id>/counts.json` (per source and job: records, missing, stale, current, units) and
  `jobs/<id>/recover-ids.tsv` (`<id>\t<job>\tmissing|stale`, the shape of the measured lists).
- **Reads.** The API's read-only `rows` route now serves `package_advisories` and `affected`, to `affected-backfill`
  only, always filtered by `?source=` (and `&source_id=` for one record's ranges). `affected` pages in the
  `affected_by_record` index order.
- `start-job` takes `--only recover --jobs <source>:<job>,... [--dry-run]`.

## Testing

- `pnpm build` (Biome including this file, `tsc`, unit tests): green, 2,388 passed, 5 skipped. Rebased on main
  (b2774f7, with #101 merged).
- **Dry run on the real snapshot.** `recover()` ran locally with a fake API holding the 18 Dec staging data: the lake
  rows of the listed jobs and `package_advisories` (with D1's malicious flag). Its output equals the measurement,
  and its id lists equal the measured lists line for line:

  | Source             | Jobs given | Missing    | Stale     | Current | Units (upserts; deletes aside) |
  | ------------------ | ---------- | ---------- | --------- | ------- | ------------------------------ |
  | ubuntu             | 8          | **52,060** | **1,769** | 13,590  | 14,071,282                     |
  | github-advisory-db | 17         | **68**     | **4**     | 38,559  | 704                            |
  | cve-list           | 1          | **0**      | **17**    | 2,594   | 126                            |

  Without the malicious flag in the snapshot, GHSA showed 431 more "stale" records. All 431 are rows staging holds
  with `malicious = 1` (checked read-only), so the flag check is right and the snapshot needed the column.
- `e2b/jobs/src/jobs/affected-recover.test.ts` (12 tests):
  - the dry run counts per job, lists the ids, and writes no marker, state or rows;
  - a write run sends a missing record whole; a stale record with a delete for the range it lost; a withdrawn record
    as deletes for every stored range; nothing for a current record or for a job not asked for;
  - after the loader applies the rows, a rerun sends nothing and removes the markers;
  - it stops at the cap shared with the main pass and keeps the markers;
  - a marker for a source without `affected` rows is removed (its `fix_refs` are the fix-commit backfills'); a
    requested one is refused;
  - the main pass on the same data sends no delete and re-sends current records: the old recovery path;
  - `run` reads `only: 'recover'`, `jobs` and `dryRun` from `request.json` and fails closed on a bad job id;
  - `run` uses the stamped `dailyWriteCap` (1,000,000 sends where 600,000 is spent) and refuses one out of range or a
    bad `meterAtStart`;
  - with the meter 10 units under the line less the reserve, only the first record goes; past the line, nothing;
  - the main and malicious passes count `recover.json`'s writes today (the re-review blocker; fails on 10af142);
  - only the pending job's lake part is downloaded;
  - `recovery not converging` is logged on the 30th write run in a row.
- `packages/core/src/budget.test.ts`: `parseRecoverCap` takes 10,000 to 1,280,000 and fails closed to 600,000.
- `test/wrangler-config.test.ts`: ti-api's `AFFECTED_RECOVER_DAILY_CAP` comes from each environment's own variable
  and is dropped when unset.
- Workers tests, run in Witness only:
  - `apps/api/test/internal-jobs.workers.test.ts`: a job with `package-drop.json` gets the marker, with the source
    and job id from its row; a job without one gets none. A recover request stores the environment's cap and
    today's meter, never the caller's values; a bad var gives 600,000 and logs without the value; a malicious
    request gets neither.
  - `apps/api/test/internal-jobs-data.workers.test.ts`: `package_advisories` and `affected` page for
    `affected-backfill` only (403 for other kinds), one source at a time, one record with `source_id`; a missing or
    bad `source` is 400.
  - `apps/collector/test/daily-jobs.workers.test.ts`: 02:30 skips the recovery pass with no marker and starts it
    with one.
- `load-shapes.test.ts`: an archive update writes `package-drop.json` (6 package rows); a change-list update does
  not. `start-job.test.ts`: `--only recover --jobs ... --dry-run`.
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
- **Archive updates still leave package rows out.** They have no line to stop at. They are now marked and
  recovered the next night. Follow-up: the sandbox reads stored `package_advisories`, so unchanged records send
  nothing.
- **Recovery takes about two weeks for Ubuntu at 1,000,000 a day** (14 M units; 24 days at the 600,000 default).
  Most of it is 200-range kernel records. The watchdog-line stop only looks at the meter at 02:30: steady writes
  later that day are never stopped, so a day with an unusually heavy afternoon (more than the 200,000 reserve) can
  still pass the line. The pass looks at today's meter only, not at earlier days.
- **The cron runs it every night while markers exist.** A source whose records never become `current` (for
  example, if the loader refused a row) keeps its markers. The job then re-sends those records nightly, inside the
  cap, `counts.json` shows them, and from the 30th run it logs `recovery not converging`. There is no give-up.
- **Not fixed from the re-review (nits).** A `missing` record does not read stored `affected` rows, so ranges
  orphaned with no `package_advisories` row would not be deleted (both tables were dropped together, so unlikely).
  Stale records with any delete are written in full by #101's filter; the cap's count already assumes that.
- **New read access.** `affected-backfill` can read `package_advisories` and `affected`, one source at a time. These
  are public advisory data, and the route only reads.
- **Sensitive paths** (`gloop risk`): `apps/api/src/routes/internal-jobs.ts` (job API: new readable tables, the
  complete route writes a marker, the start route stamps the recovery cap and reads the meter),
  `apps/api/wrangler.jsonc` (a new optional var), `apps/collector/src/daily-jobs.ts` (a new nightly job start). Human review asked.

## Recovery, after #101 and this PR are deployed

Not run: it needs the deploys, and deploying is not mine to do. From then on, new drops are recovered by the cron
with no one starting anything. The earlier drops have no markers, so they are given once by job id:

1. **Dry run.** Its counts should match the table above, less whatever changed upstream since 18 Dec:

   ```sh
   JOB_HMAC_SECRET=… pnpm --filter @ti/e2b-jobs start-job -- --api <staging api> --kind affected-backfill \
     --only recover --dry-run --jobs "$JOBS"
   ```

   Read `jobs/<id>/counts.json`, and diff `jobs/<id>/recover-ids.tsv` against the measured lists.

   `$JOBS` (`<source>:<job>`, comma-separated):
   - ubuntu: `01M8GP42DMV0RD6DVEM498C1MY-0`, `01M8H0DN8TAAPV1CD0CB6X2V50-0`, `01M8HAQ873PA68J1JN363PSC0T-0`,
     `01MA2JJGCY52NSDFBGX9E388BF-0`, `01MA2WW3BPAH309H1D6N1WZVA8-0`, `01MA375P632HZKGMJ1B5T4TFE1-0`,
     `01MA3HF8VNSKKGPVR7QP87D75X-0`, `01MA3VRVY7CE807SSNAE2X31DM-0`;
   - github-advisory-db: `01M8BVM7ESJAJFN549YMSBCQBF-0`, `01M8DF45E8ZPDMWQRKAWZXW67Q-0`,
     `01M8PST9K4FC562CQE8M4H73JB-1`, `01M8Q43WB88JDWX7TDAMM42J8E-0`, `01M8Y6PVZHSGT6RA8GT0H7JC74-1`,
     `01M9403F46RQSCNA1GA2B87G7Q-0`, `01M94Z07YMTAF6QWBJP4JC725G-1`, `01M97HCYZZ4AFSERJZAHR42EZN-1`,
     `01M9BD01KH7914WB8PGC7X1K31-0`, `01M9BQ9MS7V8R958R5N07V450C-16`, `01M9C1K6K4JSD3KCAJ7QC4F9XW-0`,
     `01M9EKZXQ17X3NP68B41KCJR48-13`, `01M9H6CNVY753XP3F11DP55CHS-0`, `01M9VT947AP5X42JXAJBSSQ6E4-1`,
     `01M9YCNV0RQ1E92JS9KRVCZ77X-1`, `01MA375P63F79SV3NMK4M0NKJJ-8`, `01MA3HF8VN66RBS6Z2TZ72WA5G-3`;
   - cve-list: `01MA3VRVY7PSWNZ1RHDYGNP3TA-0`.
2. **Write run.** Repeat the command without `--dry-run`. The jobs become markers, and the 02:30 cron then continues
   each night until a run finds nothing left and removes them.
3. **Check.** Re-run the dry run or the read-only measurement. Missing and stale should be 0 for these jobs.

## How to revert

Revert this PR's merge commit. Update jobs go back to dropping package rows past the cap, and drops go untracked.
Markers left in `lake/state/affected-backfill/pending/` are then inert: nothing reads them. Delete them if wanted.
