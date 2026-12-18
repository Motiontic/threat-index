# Staging after #101 and #102: deploy of `113b93e`, the recovery dry run and write run (2026-12-18/19)

Staging was deployed from `main` `113b93e26d01fe3cd831e2cdad89b10f439f624d`. That is `b782e5c` (#102) plus #105,
which adds evidence docs only. It carries #101 (no rewrite of unchanged Ubuntu ranges and re-sent CVE List ADP rows)
and #102 (update jobs stop at the package cap; the targeted recovery pass; `AFFECTED_RECOVER_DAILY_CAP`). This page
covers the deploy, the recovery dry run and the first write run. Production was not touched.

**Pending** (§5 and §6): day 1 of the recovery (the 02:30 UTC cron on 19 Dec) and the writes per Ubuntu and CVE List
run after the deploy. Wrangler's Cloudflare login expired at 14:14:46 UTC on 18 Dec and could not be refreshed
non-interactively, so no staging read after that time is in this page. These sections will be filled in once the login
is back.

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

## 5. Day 1: the 02:30 UTC cron on 19 Dec — PENDING

To fill in: the cron's job id (`dailyJobId('affected-backfill', '2026-12-19')`), its `counts.json` (`meterAtStart`,
`watchdogRoom`, `sent` and `units` per source, `done`), the markers left, and `budget.d1_writes` for 19 Dec before and
after the run.

## 6. Writes per run before and after #101 — after numbers PENDING

**Before** (`SELECT source_id, started_at, status, found, written FROM runs`, ti_control, 18 Dec, before the 13:44 deploy):

| Source   | Run                    | Status                         | Found | Written                                                  |
| -------- | ---------------------- | ------------------------------ | ----- | -------------------------------------------------------- |
| ubuntu   | 09:01 → 09:15          | ok (in the Worker)             | 858   | **173,129** (meter rise 583,422, #101 PROOF)             |
| ubuntu   | 12:01                  | unchanged                      | 0     | 0                                                        |
| cve-list | 00:00 → 00:16 + job    | heavy, archive `big-file` load | 1,695 | 1,323 in the Worker; the job loaded 269,677 rows           |
| cve-list | 06:00 + job → 06:10    | heavy, archive `big-file` load | –     | 240,155 rows sent, 240,053 `vulnrichment` (meter 242,393) |
| cve-list | 09:00 → 09:20          | ok                             | 1,303 | 1,707                                                    |
| cve-list | 10:21 → 10:37          | ok                             | 1,613 | 2,984                                                    |
| cve-list | 11:21 → 11:32          | ok                             | 2,014 | 1,266                                                    |
| cve-list | 12:21 → 12:30          | ok                             | 1,806 | 103                                                      |
| cve-list | 13:21 → 13:31          | ok                             | 1,931 | 1,208                                                    |

Ubuntu's 00:01, 03:01 and 06:01 runs were `heavy` (`big-file` jobs, whose package rows #102's recovery is for).

**After:** the first runs after the deploy were CVE List at 14:21 and Ubuntu at 15:01. To fill in for one full cycle
(Ubuntu every 3 h, CVE List hourly): `runs.written` per run, the meter rise across each run, and the loader's
`load_ok` `sent` / `unchanged` where logs are available. The meter stayed at 2,673,986 from 14:03 to 14:14:46, the
last read before the login expired.

## Not done here

- Production: not touched. No migration. No secret in git; the cap lives only in the owner's `.env`.
- `wrangler dev`, `pnpm dev` and local databases: not used.
