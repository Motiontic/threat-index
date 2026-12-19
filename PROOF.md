# PROOF: the recovery pass leaves a measured reserve for the day's normal writes

On 19 Dec 2026 staging's D1 meter passed the watchdog line (1,280,000) at about 03:30 UTC. Day 1 of the recovery pass
(job `01MA5SJA00545NQWC0JV4AE61C`, meter at start 226,971) sent 852,862 units, the whole room left by a flat 200,000
reserve. Ubuntu's 03:01 update job then wrote about 200,000 more. See
`docs/evidence/staging-2026-12-19-recovery/README.md` §5–6. This PR sizes the reserve from measured normal writes.
It also answers two questions about staging today.

All staging figures below come from `wrangler d1 execute <db>_staging --remote` SELECTs, read 19 Dec 03:40–03:52 UTC.
Nothing on staging was written. No local servers or databases were used.

## 1. What crossing the watchdog line does on staging

**It stops nothing.** The line is a report. Code that reads the meter:

| Where                                                                    | What it does with the meter                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `apps/collector/src/watchdog.ts:187`                                     | 14:45 UTC cron: adds a `budget` finding (`D1 writes <day>: n of 1600000`) to the watchdog report when a day passes 80%. Nothing else.                                                                                                                                            |
| `packages/core/src/budget.ts:192` via `packages/db/src/write-rows.ts:60` | **First-load chunks only:** a `first-load` reservation fails once `meter + cost > FIRST_LOAD_DAILY_CAP` (1,000,000; staging leaves `TI_FIRST_LOAD_DAILY_CAP_STAGING` unset). The loader re-queues the chunk for after 00:00 UTC (`apps/loader/src/consume.ts`, `load_deferred`). |
| `packages/core/src/budget.ts` (`reserveWrites` steady)                   | Steady writes (every in-Worker step, `big-file` update jobs, `epss-diff`, backfills) are counted and never blocked.                                                                                                                                                              |
| `apps/api/src/routes/internal-jobs.ts:423`                               | The recovery pass's start-time meter (this PR adds the reserve).                                                                                                                                                                                                                 |

So the feeds carry on after the line. What waits for the next UTC day is first-load-priority chunks, and that
started when the meter passed **1,000,000**, during day 1's recovery (226,971 + 852,862), before the watchdog line.
On staging that is `nuclei-templates`. Its 3-hourly runs go to `first-load` archive jobs (`packages/patterns/src/git.ts`),
so the 03:01 job `01MA63W0223J3B2JB1CS86HRRX-0` and the 06:00–21:00 ones load after midnight. A deferral shows in
the loader's log, not in D1, so this is the code path and not a SELECT.

**Runs on 19 Dec (`ti_control.runs`):**

- **After 03:30:** no run started up to 03:52. The 3-hourly tick is next at 06:00; the 03:20 continue tick found
  nothing to continue. NVD's 03:00 run is still `running` and writing. The meter went 1,283,278 (03:31) → 1,283,300
  (03:34) → 1,283,457 (03:51). No source was blocked.
- **The whole day so far:** `ok` 24 (13 sources), `unchanged` 10, `heavy` 6 (red-hat, ubuntu, nuclei-templates),
  `skipped` 4 (zdi and databreaches-net, link only), `running` 1 (nvd). No run is `deferred` or `failed`.
- **Deferred:** the only deferrals today are CVE List's 00:21 and 01:21 runs (`github-deferred`: its GitHub share of
  1,000 requests an hour). That has nothing to do with the D1 meter.
- **Jobs** since 00:00: the 00:01 and 03:01 cycles (nuclei-templates `first-load`, ubuntu and red-hat `big-file`, all
  complete), `search-index` (complete) and `affected-backfill` (complete). `nightly-fold` `01MA375K00NVD3P9V28K9CZGEH`
  **failed** at 02:48 with `Invalid string length`, which is unrelated to the budget and left to its own issue.

## 2. The fix: a reserve sized from measured normal writes

- **`packages/db/migrations/control/0008_budget_bulk_writes.sql`.** Adds `budget.bulk_writes INTEGER DEFAULT 0`. It
  holds the part of `d1_writes` that backfill jobs wrote. Every existing row (today's included) is set to NULL, meaning
  "not split". `NULL + n` stays NULL, so a part-day is never read as split.
- **`packages/core/src/budget.ts`.**
  - `BULK_WRITE_JOB_KINDS` (:42) lists `affected-backfill`, `fix-commits-backfill` and `fix-commits-backfill-cve`.
  - `reserveWrites(…, bulk)` (:175–183) adds steady bulk writes to `bulk_writes` in the same statement as `d1_writes`.
  - `normalWriteReserve` (:74) takes the 95th percentile (nearest rank) of `d1_writes - bulk_writes` over the 7 UTC
    days before today, never under 200,000. A day that is not split counts whole; a day with no row counts 0.
  - `recoverWatchdogRoom` (:95) is `1,280,000 - meter - reserve`.
  - `recoverMeter` (:242) is the read ti-api makes.
- **`apps/api/src/routes/internal-jobs.ts`.**
  - A recover request gets `steadyReserve` stamped next to the cap and `meterAtStart` (:423). The call logs
    `recover_reserve` with each day's figure. A caller's value is stripped by the schema and overwritten.
  - On complete, a backfill job's chunks are queued with `bulk: true` (:636). The flag comes from the job row's kind.
- **`apps/loader/src/consume.ts:45,95`.** Accepts `bulk` only as `true` on a steady chunk. It passes `bulk` to
  `writeRows`, which counts the chunk's rows, and the `fix_commits` they derive
  (`packages/db/src/fix-commits.ts`), in `bulk_writes`.
- **`e2b/jobs/src/jobs/affected-recover.ts:157–159`.** The pass sends at most
  `min(cap, 1,280,000 - meterAtStart - max(200,000, steadyReserve))`. It writes `steadyReserve` into `counts.json`
  and the `watchdog line` log. `affected-backfill.ts` parses and checks the field from `request.json`.

**What it would have done on 19 Dec.** Staging's 7 days before 19 Dec:

| Day    | `d1_writes` |
| ------ | ----------- |
| 12 Dec | 35,185      |
| 13 Dec | 5,329       |
| 14 Dec | 15,119      |
| 15 Dec | 24,170      |
| 16 Dec | 52,830      |
| 17 Dec | 1,428,341   |
| 18 Dec | 3,370,689   |

None of these days is split, so each counts whole. The reserve is 3,370,689, the room is
1,280,000 − 226,971 − 3,370,689 < 0, and the pass sends **0** instead of 852,862. The meter at 03:31 would have been
about 430,000 instead of 1,283,278. The rest of today is Ubuntu's republish: each 3-hourly job writes about 200,000,
so normal writes alone may pass the line by the end of the day. That is feed traffic, which is never stopped, and
recovery adds nothing on top of it.

**When recovery resumes.** The reserve is the largest normal day of the last 7. Staging stops being held by 17 and 18
Dec once they leave the window: 18 Dec drops out on 26 Dec. The one partial day not split (19 Dec, 1.28 M+ with
recovery in it) drops out on 27 Dec. After that every day is split, and on a quiet week (largest normal day about
53,000) the 200,000 floor applies and the 1,000,000 cap is the limit again. While Ubuntu's republish keeps normal days
near or over the line, recovery waits. That follows the owner's rule, and it also means the Ubuntu estimate in the
evidence page (last night about 4 Jan) moves out by about a week. To resume sooner, the owner's options are a smaller
window or a different percentile. Both are a one-line constant change; neither is done here.

## 3. Is #101 in effect for Ubuntu's update jobs, and why about 50,000 rows each?

**#101 is deployed and on both paths.** `git merge-base --is-ancestor b2774f7 84f0f6a` is true.

- **In the Worker:** `packageWrites` (`packages/linker/src/affected.ts`) leaves out a range equal to the stored one.
  No Ubuntu run has used this path since the deploy: every Ubuntu run has been `heavy` and handed off to `big-file`.
- **E2B jobs:** the sandbox cannot read D1, so it sends every range. The loader drops each `affected` upsert equal to
  the stored row before it is planned or metered (`apps/loader/src/consume.ts:92` → `packages/db/src/no-op.ts`).

**Why the jobs stop at about 50,000 rows.** The stop is counted in the sandbox, before #101's filter. A change-list
update stops at `UPDATE_PACKAGE_WRITE_CAP` = 200,000 package units (`e2b/jobs/src/jobs/first-load.ts:54`). Those
units are `packageUnitsOf` (:62–67): `packageWrites(…, { ranges: [] })`, which counts every range at 4 units. So a job
always takes about 200,000 / 4 = 50,000 rows of Ubuntu's 14:04 republish, whatever the loader later drops. The
republish is kernel records with about 170 ranges each, so a job takes about 280 records. That is why the cursor moves
only seconds of feed time a run: 14:04:44 → 14:06:33 over four jobs.

**Why they also write about 200,000.**

- `package_advisories` holds 1,410 Ubuntu records with `modified` from 14:04 to 14:06 on 18 Dec, with 240,477
  `affected` rows. The five jobs after the deploy sent 250,193 rows in all.
- The meter rose 203,445 from 02:31 to 03:31 apart from recovery. The 03:01 Ubuntu job, 49,984 rows, is nearly all of
  that, so the loader dropped almost nothing. Its ranges were not stored.
- These are the records the pre-deploy jobs had dropped. Day 1's counts show 1,184 Ubuntu records going from missing
  to current through these update jobs (52,060 → 50,876 missing; evidence §5).

So nothing is broken: the update jobs are writing ranges D1 did not have, which is the recovery's own work done
early. #101's two cases have not occurred since the deploy: an in-Worker Ubuntu tail and an archive re-send. No code
change is made here for (3).

## Testing

- `pnpm build` (Biome, `tsc`, unit tests): **201 files, 2,423 tests passed**, 5 skipped.
- **New pure tests, each failing on `main` (`657f469`).** Checked by stashing the three source files and running the
  tests: 6 failed, then 6 passed with the change.
  - `packages/core/src/budget.test.ts`, "the recovery reserve for normal writes":
    - 19 Dec's rows give a reserve of 3,370,689 and no room; the flat reserve gave 853,029.
    - A split day subtracts its backfill share; a day not split counts whole; a missing day counts 0.
    - The 200,000 floor holds for a new environment and for a quiet week (52,830).
    - `bulk` is refused on a first-load reservation.
  - `e2b/jobs/src/jobs/affected-recover.test.ts`:
    - "leaves the measured reserve…": sends nothing with 19 Dec's figures and keeps its markers; sends exactly what
      a 10-unit room allows; never goes under the floor.
    - "run reads steadyReserve from request.json…": the value reaches `counts.json`, and a bad one is rejected.
- **New and extended Workers tests (run in Witness, `make ci`, not on a laptop):**
  - `packages/db/test/budget.workers.test.ts`:
    - A bulk write counts in both columns; other writes count in `d1_writes` only.
    - A new day starts at 0; a NULL day stays NULL.
    - `recoverMeter` reads today and the 7-day window, and ignores the 8th day back.
  - `apps/loader/test/consume.workers.test.ts`:
    - A `bulk` chunk adds 17 to both columns; a normal one only to `d1_writes`; a NULL day stays NULL.
    - `bulk` on a first-load chunk, or a `bulk` that is not `true`, is a bad message.
  - `apps/api/test/internal-jobs.workers.test.ts`:
    - A recover request stores `steadyReserve` 700,000 from the seeded days (a split day of 100,000 normal, a day not
      split of 700,000, and a 9,000,000 day 8 days back that is outside the window). A caller's 0 is ignored.
    - The malicious pass gets no `steadyReserve`.
    - `affected-backfill` chunks are queued `bulk: true`; `first-load` and `big-file` chunks are not.

## Risk

- **Migration on a live table.** 0008 adds a nullable column with a default to `budget`, then sets it NULL. Deploy
  applies migrations before the Workers (`docs/deploy.md`), so the new loader never writes `bulk_writes` before the
  column exists. If the old loader runs after the migration (deploy order, rollback), it simply does not add to
  `bulk_writes`. Then that day's backfill counts as normal, and the reserve errs high, never low.
- **Recovery pauses on staging until about 26–27 Dec** (§2). The pause is deliberate, and normal writes are never
  held back. Production has had no recovery runs; the same rule applies there.
- **The reserve is a whole-day figure taken at 02:30.** It also covers the 2.5 hours already in the meter, so it errs
  high by up to about 10%.
- **First loads count as normal writes.** A fill week raises the reserve; first loads already stop at their own cap.
  This is the conservative choice, because `nuclei-templates`' regular updates are first-load jobs.
- **`fix-commits-backfill` derives** are now counted as bulk through `deriveFixCommitsFor(…, bulk)`. Every other
  derive is unchanged.
- **Sensitive paths.** `packages/db/migrations/control/` (a new migration; none edited) and the loader's
  message validation. No secret, no new route, nothing logged but day totals.

## How to revert

Revert the PR's commit and deploy. Recovery goes back to the flat 200,000 reserve, and the loader ignores and never
sets `bulk`. Leave migration 0008 applied: the column is unused by the old code and harmless. Never edit or remove an
applied migration. If it must go, add a new migration.
