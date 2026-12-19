# Staging after #101 and #102: deploy of `113b93e`, the recovery dry run and write run (2026-12-18/19)

Staging was deployed from `main` `113b93e26d01fe3cd831e2cdad89b10f439f624d`. That is `b782e5c` (#102) plus #105,
which adds evidence docs only. It carries #101 (no rewrite of unchanged Ubuntu ranges and re-sent CVE List ADP rows)
and #102 (update jobs stop at the package cap; the targeted recovery pass; `AFFECTED_RECOVER_DAILY_CAP`). This page
covers the deploy, the recovery dry run and the first write run. Production was not touched.

§5 and §6 were added on 19 Dec at about 03:30, once wrangler's login was back (it expired at 14:14:46 on 18 Dec).
By then staging ran `main` `84f0f6a` (deployed 18 Dec 18:26: #104, #106, #109, #110 on top of this page's code; the
recovery pass and the cap are unchanged, and day 1 stored `"dailyWriteCap": 1000000`).

Times are UTC. D1 numbers come from read-only queries, run as in #94:

```sh
# from the clean checkout of 113b93e, after the deploy wrote apps/api/wrangler.deploy.jsonc
./node_modules/.bin/wrangler d1 execute <db>_staging --remote --json \
  -c apps/api/wrangler.deploy.jsonc --env staging --command "<SQL>"
```

## 1. CI

- `witness base-deploy --project MTI` started **MTI-0 attempt 11** at about 13:40 on 18 Dec. Its build log shows
  `ti-ci: commit 113b93e26d01fe3cd831e2cdad89b10f439f624d`, `runner from main 113b93e…`, `gate files: same as main`
  and `ti-ci: all 6 steps passed` (node, lint, no-fetch, typecheck, test, test-workers: 67 files, 1,219 tests passed).
  It was ready at 13:43:51.
- `main` had moved from `b782e5c` to `113b93e` (#105) when the build ran. `git diff --stat b782e5c 113b93e` lists only
  files under `docs/evidence/`, so the deployed code is `b782e5c`'s.

## 2. Deploy

- **Cap.** `TI_AFFECTED_RECOVER_DAILY_CAP_STAGING=1000000` (owner decision: 1 M a day) was added to the owner's
  gitignored root `.env`. It is not in git.
- **Deploy.** Run from a new clean detached worktree at `113b93e`, following `docs/deploy.md` "Staging": `HEAD` = the
  commit, an ancestor of `origin/main`, no changes in the tree; `pnpm install --frozen-lockfile`, then
  `pnpm deploy:staging` with the root `.env` sourced, from **13:44:51 to 13:46:51**, exit 0.
- **Migrations:** none pending in any database.
- **Var.** The ti-api-staging upload lists `env.AFFECTED_RECOVER_DAILY_CAP ("1000000")`, and both recover jobs below
  stored `"dailyWriteCap": 1000000`.
- **Health:** `https://ti-api-staging…/v1/health is healthy` and `https://ti-web-staging…/ is serving HTML` (the
  deploy script's checks).
- **Worker versions:**

  | Worker               | Version                                |
  | -------------------- | -------------------------------------- |
  | ti-loader-staging    | `84d6a3c0-7519-4ac2-b99e-542a16b5f0fb` |
  | ti-notify-staging    | `0d03b75a-9fd1-42b4-8bc2-218c9cbe327a` |
  | ti-api-staging       | `da9338ac-5995-425a-abd1-ca3dace7983b` |
  | ti-collector-staging | `9bce3f68-aece-44a2-a929-820a6970c549` |
  | ti-mcp-staging       | `01d8cfee-7d76-486c-aa1e-c5adf2c8aeab` |
  | ti-web-staging       | `ebf8ac34-a4f4-48d3-b075-7350ac88f75f` |

- **E2B template: rebuilt.** #101 and #102 change `e2b/jobs` (`first-load.ts`, the new `affected-recover.ts`), and
  the deploy does not build the template. `node e2b/build-template.mjs threat-index-jobs-staging` was run from the same
  checkout: template `fglgiheoao9xit4l8ar4`, build `1849b0bc-3f34-4fc4-935d-8de9a0f6c2a7`. The build re-ran
  `COPY jobs/dist/ /app/` (not cached), and the bundled `run.mjs` contains the recovery pass.

## 3. Recovery dry run

```sh
JOB_HMAC_SECRET=… pnpm --filter @ti/e2b-jobs start-job -- --api <staging api> --kind affected-backfill \
  --only recover --dry-run --jobs "$JOBS"   # the 26 jobs listed in #102's PROOF, "Recovery"
```

Job **`01MA4PNBVZ9233QNPGS9NNBNX8`**, 13:50:00 → 13:55:41, complete. Its `jobs/<id>/counts.json` is
[`dry-run-counts.json`](dry-run-counts.json).

| Source             | Jobs | Records | Missing    | Stale     | Current | Units (upserts) | #102 measured: missing / stale / current / units |
| ------------------ | ---- | ------- | ---------- | --------- | ------- | --------------- | ------------------------------------------------ |
| ubuntu             | 8    | 67,419  | **52,060** | **1,769** | 13,590  | 14,071,282      | 52,060 / 1,769 / 13,590 / 14,071,282             |
| github-advisory-db | 17   | 38,632  | **68**     | **4**     | 38,559  | 704             | 68 / 4 / 38,559 / 704                            |
| cve-list           | 1    | 52,595  | **0**      | **17**    | 2,594   | 126             | 0 / 17 / 2,594 / 126                             |

- **Every count matches** #102's measurement, and the Ubuntu per-job counts match #101's table (for example
  `01MA3HF8…` 8,346 missing / 1,010 stale, `01MA2WW3…` 9,986 / 0). Nothing changed upstream between 18 Dec's snapshot
  and this run.
- **Id lists.** `jobs/<id>/recover-ids.tsv` has **53,918** lines (52,128 `missing`, 1,790 `stale`), which is
  53,829 + 72 + 17. The GHSA part equals the measured GHSA list **line for line** (72 lines, `diff` empty). The Ubuntu
  and CVE List measured lists were not on the machine that ran this, so for those the check is exact counts per job
  and units, not a line diff. The TSV (3.2 MB) stays out of the repo; sha256
  `3c84774788cfe3d5f8839565edae05359ece04e0557aadb84f1aef52a87368d5`. It is in R2 at
  `jobs/01MA4PNBVZ9233QNPGS9NNBNX8/recover-ids.tsv`.
- **The dry run writes no marker** (#102's unit test; the one marker read back in full in §4 carries the write run's time, 13:56:16).

## 4. Write run 1

The same command without `--dry-run`: job **`01MA4Q0ND35HWJF7NFAMPG20C7`**, 13:56:10 → 14:01:20, complete. Its
`counts.json` is [`write-run-1-counts.json`](write-run-1-counts.json).

- **It sent nothing, as designed.** `meterAtStart` was **2,673,986** (18 Dec's meter, after the day's fills in
  `staging-2026-12-18b`), so `watchdogRoom` = 1,280,000 − 200,000 − 2,673,986 = **−1,593,986**. Every source shows
  `sent: 0`, `units: 0`, `done: false`, with the same missing / stale / current counts as the dry run.
- **Markers: 26 of 26.** Each `lake/state/affected-backfill/pending/<source>/<job>.json` exists with
  `"kind":"request"` (read back one by one with `wrangler r2 object get`); the Ubuntu `01M8GP42…` one reads
  `"at":"2026-12-18T13:56:16.382Z"`. With
  markers present, the 02:30 cron starts `affected-backfill { only: 'recover' }` each night until a run finds a source
  done and removes its markers.
- **What day 1 should do.** On a quiet day the meter at 02:30 is about 50,000, so the room is about 1,030,000 and the
  1,000,000 cap applies. The upserts total 14,071,986 units (14,071,282 + 704 + 126, deletes aside), so Ubuntu needs
  about 14–15 nights; GHSA and CVE List are a few hundred units each.

## 5. Day 1: the 02:30 UTC cron on 19 Dec

The 02:30 cron started job **`01MA5SJA00545NQWC0JV4AE61C`** (`affected-backfill`, 02:30:55 → 02:47:50, complete). Its
`counts.json` is [`day-1-counts.json`](day-1-counts.json).

- **Room.** `meterAtStart` **226,971**, so `watchdogRoom` = 1,280,000 − 200,000 − 226,971 = **853,029**. That is
  below the 1,000,000 cap, so the watchdog line, not the cap, set day 1's size.
- **Sent: 852,862 units** (`recover.json`: `writesToday` 852,862), 167 under the room.

| Source             | At the run's start: missing / stale / current | Sent (records) | Units sent | Rows present now (of the dry run's ids)  | Left (estimate)                              |
| ------------------ | --------------------------------------------- | -------------- | ---------- | ---------------------------------------- | -------------------------------------------- |
| ubuntu             | 50,876 / 1,751 / 14,792                       | **12,328**     | 852,128    | missing: **12,029 of 52,060**; stale ones had a row already | **about 40,300 records, at most 13.22 M units** |
| github-advisory-db | 68 / 4 / 38,559                               | **72**         | 700        | missing: **68 of 68**                    | 0 (markers go on day 2)                      |
| cve-list           | 0 / 17 / 2,594                                | **17**         | 34         | stale ones had a row already             | 0 (markers go on day 2)                      |

- **"At the run's start" differs from the dry run** for Ubuntu (missing 52,060 → 50,876, current 13,590 → 14,792):
  the Ubuntu update jobs after the deploy (§6) re-sent about 1,200 of these records with their package rows, which #102
  now keeps instead of dropping.
- **Rows present now.** `SELECT COUNT(*) FROM package_advisories WHERE source = ? AND source_id IN (…)` over the dry
  run's `recover-ids.tsv`, in batches of 2,500 (ti_advisories, read at about 03:30). 12,029 of the 52,060 missing
  Ubuntu records now have a row: about 10,850 from day 1 and about 1,180 from the update jobs. The pass works in id
  order (`UBUNTU-CVE-2006-…` first), so day 1 did the older, smaller records: 852,128 units for 12,328 records is about
  69 a record, against about 261 a record over the whole set (14,071,282 units for 53,829 records).
- **Markers: 26 of 26 still there.** That is by design: a source's markers go only when a run finds nothing missing or
  stale for it. Day 1 sent everything GHSA and CVE List had, and every GHSA and CVE List row is now present, so the 20
  Dec run should find them `current` and remove their 18 markers. `recover.json` counts 2 write runs in a row for each
  source (`records: 2`; write run 1 on 18 Dec counted although it sent nothing).
- **Meter.** `budget.d1_writes` for 19 Dec: **226,971** at 02:31 (the 00:01 Ubuntu job, the CVE List hourly runs and the
  02:30 jobs), **1,283,278** at 03:31, **1,283,300** at 03:34. The recovery is 852,862 of that. The other ~203,000
  between 02:31 and 03:31 is mostly the 03:01 Ubuntu update job (49,984 rows sent, §6). **The 1,280,000 watchdog line
  was passed at about 03:30**, an hour after the pass started. #102 PROOF (Risk) says this can happen: the pass looks
  at the meter only as it starts, and its 200,000 reserve is for the rest of the day. While Ubuntu's 18 Dec republish
  lasts (§6), each 3-hourly Ubuntu job adds up to about 200,000 units, so 19 Dec will end well past the line, and so
  will the next nights unless the republish ends.

**When it finishes.** GHSA and CVE List: day 2 (the 20 Dec run removes their markers). Ubuntu: **not day 2 or day 3**.
About 13.2 M units are left: the dry run's 14,071,282 less day 1's 852,128, and a little less for the records the
update jobs loaded. The pass sends whole records in id order, and the large kernel records (about 600 units each) are
still ahead. At the 1,000,000 cap that is 14 more nights. At day 1's actual room of about 853,000 (the 00:01 Ubuntu job
lands before 02:30 every day) it is 16 more nights, so the last Ubuntu night is about **4 Jan 2027** (2 Jan at the full
cap). Only a dry run can give the exact remainder in units. That needs a job start, which is not a SELECT, so it was not
run here.

## 6. Writes per run before and after #101

**Ubuntu: no in-Worker run since the deploy, so #101's tail case (expected about 899 rows, not 170,000) has not come
up yet.** Every Ubuntu run since 13:46 on 18 Dec was `heavy` and handed off to a `big-file` job. Ubuntu republished a
large batch at 14:04–14:06 on 18 Dec, and those jobs are working through it. `runs.written` is 0 for every `heavy` run.
What each job sent, from its `inbox/<job>/manifest.json` (rows over all chunks):

| Ubuntu `big-file` job                     | Start (UTC)  | Rows sent  | Cursor after                          | Package rows |
| ----------------------------------------- | ------------ | ---------- | ------------------------------------- | ------------ |
| `01MA2WW3…` (before the deploy)           | 17 Dec 21:01 | 31,840     | 2026-11-24T14:55:43                   | dropped      |
| `01MA375P…` (before)                      | 18 Dec 00:01 | 28,217     | 2026-12-05T10:07:15                   | dropped      |
| `01MA3HF8…` (before)                      | 03:01        | 26,403     | 2026-12-15T17:48:24                   | dropped      |
| `01MA3VRV…` (before)                      | 06:01        | 32,054     | 2026-12-18T00:51:44                   | dropped      |
| in the Worker (before)                    | 09:01        | **173,129** written (meter rise 583,422) | 858 records       | sent (all ranges) |
| `01MA4TNM…` (after)                       | 15:00        | 50,140     | 2026-12-18T14:04:44                   | kept, stopped short |
| `01MA54Z7…` (after)                       | 18:01        | 50,005     | 2026-12-18T14:05:36                   | kept, stopped short |
| `01MA5F8V…` (after)                       | 21:02        | 50,091     | 2026-12-18T14:06:25                   | kept, stopped short |
| `01MA5SJD…` (after)                       | 19 Dec 00:01 | 49,973     | 2026-12-18T14:06:29                   | kept, stopped short |
| `01MA63W0…` (after)                       | 03:01        | 49,984     | 2026-12-18T14:06:33                   | kept, stopped short |

- **#102 is working as designed.** Each job after the deploy stops at the 200,000-unit package cap, keeps its package
  rows, and moves the cursor only a few seconds of feed time (14:04:44 → 14:06:33 over four jobs). Before the deploy the
  jobs dropped every package row, which is how the 53,829 lost records came about.
- **What these jobs cost.** Rows written per job cannot be split out by SELECTs: `budget` is one daily total, and
  `wrangler d1 insights` adds up by statement, not by job. The upper bound comes from the meter: 19 Dec's meter was 226,971
  at 02:31. That covers the 00:01 job, 3 CVE List runs (1,195 written) and the 02:30 nightly jobs, so the 00:01 job wrote at
  most about 225,000 units for its 49,973 rows. That is about the 200,000 cap: #101's loader diff saves little here,
  because these are records Ubuntu changed (or that were missing), not re-sends.
- **18 Dec after the deploy.** Meter 2,673,986 at 14:14 → **3,370,689** for the day (+696,703). That is three Ubuntu
  jobs, ten CVE List runs, and the 18:26 deploy's first apply of the `fix_commits` backfill (#104, see #108), so it cannot be
  split by writer.

**CVE List: no archive load since the deploy, so #101's re-sent ADP case (240,155 → 0) has not come up either.** Every
hourly run since 14:21 went through the commit path in the Worker. `SELECT … FROM runs` (ti_control):

| Run (UTC)              | Found | Written |
| ---------------------- | ----- | ------- |
| 18 Dec 14:21 → 14:31   | 1,873 | 64      |
| 15:21 → 15:34          | 1,771 | 138     |
| 16:21 → 16:34          | 1,858 | 448     |
| 17:21 → 17:40          | 1,282 | 1,260   |
| 18:21 → 18:31          | 1,929 | 517     |
| 19:21 → 19:34          | 1,800 | 699     |
| 20:21 → 20:32          | 1,865 | 1,010   |
| 21:21 → 21:30          | 1,875 | 2       |
| 22:21 → 22:41          | 1,184 | 439     |
| 23:21 → 23:35          | 1,580 | 888     |
| 19 Dec 00:21 → 00:34   | 1,719 | 1,124   |
| 01:21 → 01:31          | 1,759 | 22      |
| 02:21 → 02:25          | 1,039 | 49      |

After the deploy: 2 to 1,260 written a run (median 448), against 103 to 2,984 in the five runs before (median 1,266).
Every run to 01:21 stopped at its GitHub share (`github-deferred`, 1,000 requests), so `found` is set by the share and
not by CVE List's own pace.

**Summary.** No run since the deploy has rewritten a whole Ubuntu record set or re-sent a CVE List archive. #101's two
cases did not come up in this cycle, so neither "before vs after" figure here is a measurement of #101 itself. #101's
own fixture measurements (899 / 1,880 and 0 / 0) stay the evidence for it. To see it on staging, one of these is needed:
the first in-Worker Ubuntu tail once the 14:04 republish is drained, or the next CVE List archive fallback.

## Not done here

- Production: not touched. No migration. No secret in git; the cap lives only in the owner's `.env`.
- `wrangler dev`, `pnpm dev` and local databases: not used. D1 was only read (SELECTs); the meter was not touched.
