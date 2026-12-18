# Staging after #95: deploy of `4302bfe`, the GitHub fair share, cycles 06:00 and 09:00 (2026-12-18)

Staging was deployed from `main` `4302bfe04b6855fe970abdb570badc1ebfd96164` (#95: a per-source share of the
GitHub hour, a 3,000 file pool and a 1,000 floor, CVE List big commits through the commit and contents API, control
migration 0006). It follows `docs/evidence/staging-2026-12-18/` (#94). Production was not touched and no GitHub
Actions ran. §1–§9 cover the #95 deploy and the cycles to 10:28.

Later the same day, staging was deployed three more times: `74e7f6b` (#97), `4552d40` (#98, #99) and `adf49bf` (#103).
By the owner's decision, every queued staging step then ran on 18 Dec: `fix-commits-backfill-cve` days 3 and 4, the
GHSA backfill, the CPE first load, and the MIT AI risk and GitHub repo advisories first runs. Going past the 1 M
first-load cap was approved for this. §10–§17 cover those steps, the D1 cost and the blind hand check of the
fix-commit tiers.

Times are UTC on 2026-12-18. Every D1 number comes from a read-only query, run as in #94:

```sh
# from the clean checkout of 4302bfe, after `node scripts/wrangler-config.mjs staging api` wrote apps/api/wrangler.deploy.jsonc
./node_modules/.bin/wrangler d1 execute <db>_staging --remote --json \
  -c apps/api/wrangler.deploy.jsonc --env staging --command "<SQL>"
```

## 1. CI and deploy

- **Witness:** `witness base-deploy --project MTI` started MTI-0 attempt 7 at 04:22. Its build log shows
  `ti-ci: commit 4302bfe04b6855fe970abdb570badc1ebfd96164`, `runner from main 4302bfe…`, `gate files: same as main`
  and `ti-ci: all 6 steps passed` (node, lint, no-fetch, typecheck, test: 2,237 passed and 3 skipped, test-workers:
  1,196 passed). It was ready at 04:26.
- **When:** the deploy waited for the hour boundary (#95 PROOF, Risk: "The deploy hour"). Hour 04 had used only 150
  requests by then, all `fix-reach`, so the floor would not have been refused in any case.
- **Deploy:** run from a new clean detached worktree at `4302bfe`, following `docs/deploy.md` "Staging". The script
  checked that `HEAD` = the commit, that it is an ancestor of `origin/main`, and that the tree was clean. Then it ran
  `pnpm install --frozen-lockfile` and `pnpm deploy:staging`, from 05:00:48 to 05:02:45, exit 0.
- **Migration:** `ti_control` **0006_github_source_share** applied at **05:00:51**. The other databases had none pending.
  `github_budget` has the new `file_requests` column, and `github_source_budget` exists.
- **Health:** `/v1/health` returned `{"ok":true}`, and the site served HTML (the deploy script's checks).
- **Worker versions:**

  | Worker | Version |
  | --- | --- |
  | ti-loader-staging | `7cbdb97d-ad01-45b5-bd49-ed323fbb9d39` |
  | ti-notify-staging | `7ac6b10d-a9c6-4e82-9ee7-9f708436fa96` |
  | ti-api-staging | `fafe8e30-c8fb-498a-a8f1-5e833a9ac60a` |
  | ti-collector-staging | `ce5ef39b-bf50-4e9f-9769-9b349e954d41` |
  | ti-mcp-staging | `36c581ff-1988-45d0-a1d7-3acb898dfade` |
  | ti-web-staging | `f0ab9ea4-af69-422b-84f6-bdf81803b81b` |

- **E2B template:** not rebuilt. #95 changes no E2B job code; `e2b/jobs` imports only `globToRegExp` from
  `@ti/patterns`.

## 2. GitHub requests per hour, by reader

`SELECT * FROM github_budget` and `SELECT * FROM github_source_budget` (ti_control). Hour 04 is before the deploy (no
per-reader rows then). Hour 10 was read at 10:28, while CVE List was still running.

| Hour | Total | File pool | Floor | `fix-reach` | CVE List | Vulnrichment | GHSA DB | PoC-in-GitHub | OpenSSF | Nuclei | Metasploit | `rate_remaining` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 04 | 150 | – | – | (150) | | | | | | | | 4,850 |
| 05 | 150 | 0 | 150 | 150 | | | | | | | | 4,856 |
| 06 | 904 | 581 | 323 | 150 | 7 | 585 | 139 | 1 | 1 | 20 | 1 | 4,859 |
| 07 | 150 | 0 | 150 | 150 | | | | | | | | 4,856 |
| 08 | 150 | 0 | 150 | 150 | | | | | | | | 4,861 |
| 09 | 1,681 | 1,216 | 465 | 150 | **1,000** | 412 | 3 | 99 | 11 | 5 | 1 | 3,782 |
| 10 (to 10:28) | 503 | 229 | 274 | 150 | 353 | | | | | | | 4,852 |

- **No reader went over its share.** `SELECT MAX(requests) FROM github_source_budget` = **1,000**, which is CVE List in
  hour 09. No hour went over 4,000 (the highest is 1,681), the file pool over 3,000 (the highest is 1,216) or the
  floor over 1,000 (the highest is 465).
- **`fix-reach` got its 150 on every tick:** 05:20, 06:20, 07:20, 08:20, 09:20 and 10:20. Each time the floor's use
  was under 500 when the tick started. `fix_reach_spend` went from 1,350 (04:23) to **2,120** (10:21), `paused = 0`.
- **No other user of the token showed up.** In #94 §5 the token's remaining quota fell about 3,400 faster than MTI
  spent. Here `rate_remaining` stayed at 3,782 or more, which MTI's own counts explain.

## 3. GitHub host stops

`SELECT * FROM github_host_stop` and `SELECT * FROM github_stop` hold only the two old stops, which both expired at
2026-12-18 00:00 (raw.githubusercontent.com, from 17 Dec 18:00; and the global 429 stop from 17 Dec 00:00). **No new
stop fired** between the deploy and 10:28: no 403, no 429, and no `api.github.com` stop.

## 4. The 06:00 cycle

`SELECT … FROM runs WHERE started_at >= '2026-12-18T05:00'` and the same on `jobs`.

| Source | Status | Found / written | Notes |
| --- | --- | --- | --- |
| CVE List | `heavy` 06:00:05 → 06:00:15 | – | **`big-file` job** 06:00:12 → **06:10:49, complete** (no 429); cursor settled at `981f43d` |
| CISA Vulnrichment | ok 06:00 → 06:06 | 581 / 71 | 585 requests, cursor at head |
| GitHub Advisory DB | ok 06:00 → 06:07 | 25 / 212 | |
| OpenSSF malicious | `unchanged` | – | 1 request; its backlog had already finished at 03:27 (below) |
| PoC-in-GitHub, Metasploit | `unchanged` | – | |
| Nuclei | `heavy`, `first-load` job complete 06:06 | 11 / – | |
| osv, red-hat, ubuntu | `heavy`, `big-file` jobs complete (06:00, 06:06, 06:24) | | |
| NVD | ok 06:00 → 06:57 | 87 / 19 | step limit, as usual |
| debian, enisa, cisco, bsi, sec-edgar, hibp, cisa-advisories, cisa-kev, exploit-db | ok / unchanged | | |

**Why CVE List still went to the archive at 06:00.** It was 375 commits behind (cursor `5e54f8e`, set at 00:26),
because its 03:00 job had failed. #95's commit path is taken only when the narrowed range is one commit whose parent is
the base. It narrows to `compare.commits[0]`, but GitHub's compare lists only the **last** 250 commits of a longer
range. Checked by hand at 05:00: `compare 5e54f8e...main` had 375 commits, and its `commits[0]` (`dd0ecf3`) had parent
`58f2616`, not the base; `compare 5e54f8e...dd0ecf3` was still 126 commits and 300 files. So `commitStep` handed the
narrowed head to the archive ("more than 300 files between …"), as it does for any range of more than 250 commits.
The job loaded from codeload without a 429 this time, and settled the cursor at that narrowed head, `981f43d`, which is
a commit of 15 Dec 23:16, not the branch tip. Both archive loads of 18 Dec (00:26 at `5e54f8e` and 06:10 at
`981f43d`) were narrowed heads from 15 Dec, so CVE List's data was about 2.5 days old while its health read `live`.

## 5. The 09:00 cycle, and the continue tick

| Source | Status | Found / written | Requests (hour 09) |
| --- | --- | --- | --- |
| CVE List | **ok** 09:00:04 → 09:20:27, `github-deferred` | 1,303 / 1,707 | **1,000** |
| CISA Vulnrichment | ok 09:00 → 09:05 | 400 / 3 | 412 |
| GitHub Advisory DB | ok | 0 / 0 | 3 |
| OpenSSF malicious | **ok** 09:01:24 → 09:01:35 | 16 / 26 | 11 |
| PoC-in-GitHub | ok 09:01 → 09:03 | 945 / 13 | 99 |
| Metasploit | `unchanged` | – | 1 |
| Nuclei | `heavy`, `first-load` job complete 09:06 | | 5 |
| red-hat | `heavy`, `big-file` complete 09:06 | | – |
| osv | ok | 16 / 32 | – |
| ubuntu | **ok, in the Worker** 09:01 → 09:15 | 858 / **173,129** | – |
| NVD | running at 10:28 | | – |
| debian, bsi-cert-bund, cisco, enisa, … | ok / unchanged | | – |

- **CVE List read in the Worker, through the guard.** No `big-file` job was created. Its run reached the 1,000 share
  at 09:20 and ended `ok` with `github-deferred: this source's GitHub share for the hour is used (1000); continues on
  the next run from the saved cursor (after 71 steps)`, keeping a mid cursor. It moved 64 commits (`981f43d` →
  `421cc58`).
- **The 09:20 tick planned CVE List** the moment its run ended. That run ended `skipped` (`… share for the hour is used
  (1000) … after 0 steps`) and sent no GitHub request, as #95 PROOF (Risk, "More runs") says. CVE List's share stayed at
  1,000.
- **The other readers were not starved.** In the same hour, Vulnrichment got 412, PoC-in-GitHub 99, OpenSSF 11 and
  `fix-reach` its 150.
- **The 10:20 tick resumed CVE List** from its saved cursor (run started 10:21:00, still running at 10:28 with 474 found,
  416 written), in the Worker, on hour 10's new share (353 requests by 10:28). No archive job was created. By 10:28 its
  cursor was at `3906b30` (16 Dec 14:50), 31 commits on from 09:20 and **312 commits behind `main`**. At this pace
  (64 commits for 1,000 requests in hour 09) it needs about 5 more hours of shares to reach the tip.

## 6. OpenSSF

OpenSSF's backlog from hour 00 (#94 §7) **had already finished before this deploy**: the 03:00 run ended `ok` at 03:27
with 885 found and 1,634 written, and settled the cursor at `a779f17`, which was the repo's head (02:23). Hour 03 used
1,736 GitHub requests under the old code. So the fair share was not exercised on OpenSSF's backlog. After the deploy
OpenSSF ran as a normal incremental source: `unchanged` at 06:00 (1 request) and `ok` at 09:00 (16 found, 26 written, 11
requests, cursor at head `b3cc707`). The share was exercised instead by CVE List in hour 09 (§5).

## 7. Source health

`GET /v1/sources` and the homepage:

| | Before deploy (04:30) | After 06:00 | After 09:00 (09:25) |
| --- | --- | --- | --- |
| live | 35 | **36** | 36 |
| failing | 3 (CVE List, Trickest, VCDB) | 2 (Trickest, VCDB) | 2 (Trickest, VCDB) |
| behind | 0 | 0 | 0 |
| CVE List | failing | live | live (`lastRunStatus` `skipped`, last success 09:20) |
| OpenSSF | live | live | live |
| Homepage | | "36 live … 17 more coming" | "36 live … 17 more coming" |

CVE List counts as live by the health rule, but its data lags (§4, §5).

## 8. Reachability (guard (b))

`SELECT reach_status, reach_method, reachable, COUNT(*) FROM fix_commits WHERE reach_checked_at IS NOT NULL GROUP BY 1, 2, 3`
(ti_advisories), at 09:35:

| `reach_status` | Method | `reachable` | Rows | (#94, 03:25) |
| --- | --- | --- | --- | --- |
| `default_branch` | github-compare | 1 | 1,512 | |
| `exists` | git-upload-pack | 1 | 7 | |
| `off_default` | github-compare | 0 | 546 | |
| `missing` | github-compare | 0 | 16 | |
| `unsupported` | git-upload-pack | NULL | 4 | |
| `error` | git-upload-pack | NULL | 2 | |
| **reachable 1 / 0** | | | **1,519 / 562** | 899 / 295 |

- Advisory silver rows passing both guards (`own_record = 1 AND reachable = 1`): **1,517** (897 in #94).
- Advisory silver rows still unchecked: 6,137 of 8,224.
- `fix_reach_spend`: 2,120 GitHub of the 8,000 total cap, 25 other.

## 9. D1 meter

`SELECT day, d1_writes FROM budget` (2026-12-18) gives the meter. It is one daily total, in D1 write units, with no
per-writer split. So each rise below is set against what wrote in that interval:

- for jobs, the rows in their manifest (`inbox/<job>/manifest.json` in R2, the sum of `chunks[].rows`);
- for Worker runs, `runs.written`.

Rows are not units: an upsert also writes its indexes, and the loader's derived tables add more. The 00:49 and 03:25
readings are from #94 §7.

| Interval | Meter at end | Rise | What wrote in it |
| --- | --- | --- | --- |
| 00:00 → 00:49 | 918,739 | 918,739 | `fix-commits-backfill-cve` fill day 2: **299,995** units (its `counts.json`), 59,999 inbox rows; **CVE List archive load** (00:16 → 00:26, cursor `5e54f8e`): **269,677** rows; Ubuntu `big-file` (→ 00:23): 28,217 rows; CWE first load: 957 rows; Worker runs catching up after 17 Dec's raw stop (OpenSSF 2,155, PoC-in-GitHub 208, Vulnrichment 188 written) |
| 00:49 → 03:25 | 979,108 | 60,369 | 03:00 cycle: Ubuntu `big-file` 26,403 rows; OpenSSF 1,634 written; debian 304; nightly-fold and search-index jobs (no inbox rows) |
| 03:25 → 06:04 | 987,046 | 7,938 | `fix-reach` ticks and small runs |
| 06:04 → 06:13 | 1,229,439 | **242,393** | **CVE List archive load** (06:00 → 06:10, cursor `981f43d`): **240,155** rows; osv, red-hat and Nuclei jobs: 0 rows |
| 06:13 → 09:03 | 1,412,269 | 182,830 | Ubuntu `big-file` (→ 06:24): 32,054 rows; GHSA DB 212, debian 208, Vulnrichment 71 written |
| 09:03 → 09:23 | **1,995,691** | **583,422** | **Ubuntu's 09:00 Worker run: 173,129 written** (858 found); CVE List 1,707; debian 992; others under 50 |
| 09:23 → 10:21 | 1,996,187 | 496 | `fix-reach`, CVE List's 10:21 run starting |

By writer, for the whole day to 10:21 (about 2.0 M units):

| Writer | Units | How it is known |
| --- | --- | --- |
| Ubuntu | **about 0.65 M** | 583,422 in its 09:00 run's interval, where nothing else wrote much; plus three `big-file` jobs of 86,674 rows in all (the 03:00-cycle interval, whose largest writer was its 26,403-row job, rose only 60,369) |
| CVE List archive loads | **about 0.51 M or more** | 240,155 rows ≈ the 242,393 rise at 06:10; 269,677 rows at 00:26. The loader drains a job's chunks from a queue, so part of the 06:13 → 09:03 rise is probably the tail of the 06:10 load. |
| `fix-commits-backfill-cve` fill day 2 | **0.30 M** | its own `counts.json` (299,995) |
| Everything else (CVE List and GitHub sources in the Worker, debian, CWE, NVD, `fix-reach`, the loader's derived writes) | about 0.5 M | the rest |

- The 1 M first-load cap was crossed at 06:10 by CVE List's archive load. The 1.6 M `D1_DAILY_WRITE_LIMIT` was crossed
  at 09:00–09:15 by Ubuntu's Worker run. Neither is a `first-load` job, so neither was held back: they are `steady`
  writes, which `reserveWrites` counts but never blocks.
- The day is past `FIRST_LOAD_DAILY_CAP` (1,000,000), so `first-load` jobs are deferred to 19 Dec. It is also past the
  watchdog's 80% line (1,280,000) and `D1_DAILY_WRITE_LIMIT` (1,600,000), the project's own share of the monthly
  writes. The watchdog will flag 18 Dec.
- **Ubuntu's 09:00 run** ran in the Worker (`ok`, 858 found, 173,129 written) instead of handing off a `big-file` job,
  as it had done every cycle since 17 Dec 18:00. It is not a GitHub source and not part of #95.
- **CVE List's two archive loads** are the cost of open item 1. Each one reloads about 240,000–270,000 records, where an
  in-Worker catch-up of the same range writes only the changed files (1,707 written for 64 commits in hour 09).

## 10. Deploys of #97, #98/#99 and #103

Each deploy used the same procedure as §1. First, a green Witness `base-deploy` build (`MTI-0`) of the `main`
commit. Then `pnpm deploy:staging` from a clean detached checkout, with the root `.env` sourced. Then the E2B jobs
template was rebuilt (`node e2b/build-template.mjs threat-index-jobs-staging`) when the jobs image changed.

| `main` commit | PRs | Witness | Deployed | Migrations | Template |
| --- | --- | --- | --- | --- | --- |
| `74e7f6b` | #97 (cpe-dictionary, mit-ai-risk, NVD shared budget) | MTI-0 attempt 8, green | 10:36 → 10:38 | control `0007_rate_budget` (10:36:04), advisories `0009_cpe_products` (10:36:08) | rebuilt, build `d96cfa78…` |
| `4552d40` | #98 (GHSA backfill), #99 (github-repo-advisories) | MTI-0 attempt 9, green | 11:04 → 11:06 | none | rebuilt, build `d1711bce…` |
| `adf49bf` | #103 (per-environment first-load cap) | MTI-0 attempt 10, green | 12:24 → 12:26, with `TI_FIRST_LOAD_DAILY_CAP_STAGING=4000000` | none | not needed |
| `adf49bf` | the same, cap restored | (same build) | 12:49, with the variable unset | none | not needed |

`/v1/health` returned `ok` after each deploy.

## 11. `fix-commits-backfill-cve` days 3 and 4

The state is in R2 at `lake/state/fix-commits-backfill-cve/state.json`. Its `day` had already been used for 18 Dec
(`writesToday` 299,995, day 2). So `day` was set back to `2026-12-17` before each run, which gave the job a fresh
300,000-unit day. The original state is kept outside the repo.

Columns:

- **AC17**: distinct CVEs published since 2024 that have a high- or medium-confidence fix commit.
- **2024+ CVEs with gold or silver**: distinct CVEs published since 2024 that have a gold or silver fix commit.
- **Meter**: `budget.d1_writes` for 18 Dec.

| Step | Job | Ran | Units (`counts.json`) | Inbox rows | Meter after | AC17 | 2024+ CVEs with gold or silver | `fix_commits` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| before | | | | | 2,013,045 | 33,080 | 25,469 | 164,343 |
| day 3 | `01MA4EK67KZ253DTP1W6K25VYF` | 11:29 → 11:33 | 299,990 | 59,998 | 2,316,391 | 35,293 | 27,800 | 171,679 |
| day 4 | `01MA4F80ZF05Y4FNRJVEGSJ2A3` | 11:40 → 11:44 | 112,850 | 22,570 | 2,429,697 | **36,681** | **29,203** | **174,153** |

Day 4 finished the walk. The state is now `{"day":"2026-12-18","writesToday":112850,"after":"nvd\u0000CVE-2026-98432","done":true}`.

`fix_commits` by origin and grade after day 4:

| Origin | gold | silver | none |
| --- | --- | --- | --- |
| `cna_git` | 112,264 | | |
| `patch_ref` | | 12,954 (4,974 before day 3) | 2,493 (663 before day 3) |
| `advisory` | | 8,224 | 38,218 |

The days added no gold rows: gold comes from CNA git references, which the earlier days had already covered. The new
rows are `patch_ref` silver and `none`.

## 12. GHSA backfill (#98)

The first job `01MA4FSGGQHM8Y7BSD0Y6T00P2` (head `f936684`) queued 1,768 rows. All of them were deferred, because the
day was past the 1 M first-load cap. After #103 raised the cap (§15), the re-run `01MA4HWMTG0WF6TJ374J9WKP9J` loaded.

| | 2024 | 2025 | 2026 | 2024+ |
| --- | --- | --- | --- | --- |
| before (11:06) | 3,463 | 3,582 | 12,629 | 19,674 |
| after | 3,566 | 3,674 | 13,318 | **20,558** |

That is **20,558 of GitHub's 20,753**, exactly #98's expected count. The 195 left out each name a CVE that MTI has no
record of: 151 cold pre-2024 CVEs, 39 reserved ids that were never published, and 5 rejected (#98's own check).
`github-advisory-db` now holds 21,238 advisories rows in all.

## 13. CPE first load (#97)

The KV override `source:cpe-dictionary` → `{"ingest":false}` had held the source back. The first job
`01MA4GBVCT2XX9DAXH74KBRXA6` wrote 190,989 rows in 382 chunks and set the cursor to `2026-12-18T04:50:00.000Z`. Its
chunks were deferred by the cap. Once the cursor was set, the override was deleted, and `/v1/sources` showed
`cpe-dictionary` as `stored`. After #103, the re-run `01MA4J93JAFM31Q9AA5ZA482ZY` loaded every chunk with no load
failure.

- **`cpe_products` = 154,354 rows** (3,362 renamed; 25,006 vendors).
- The 190,989 manifest rows include product keys that repeat across the feed's chunks, which explains the gap. This
  was checked against the deferred job's chunks, still in R2; the loaded job's chunks are deleted after loading.
- #97 estimated about 230,000 rows from a 66k-name sample. The real count is a third lower.

## 14. MIT AI risk, NVD shared budget, GitHub repo advisories

- **mit-ai-risk:** a `big-file` job (`01MA4GC1J3QSJZFTQSB585KX4P-0`) ran 12:00 → 12:01 and loaded 3,438 rows.
  `SELECT COUNT(*) FROM techniques WHERE framework = 'airisk'` = **3,438**, and `/v1/sources` shows it as `stored`.
- **NVD shared budget (#97):** `rate_budget` group `nvd` at 12:54 had 88 windows of 30 s, **at most 4 requests in any
  window**, and 258 requests in all. NVD's 12:00 run was still `running` and live (133 found, 102 written).
- **github-repo-advisories (#99):** its first run `01MA4GC1J3YY2B3X96DCM1JJZW` ran from 12:01:30 to 12:30:27 and ended
  `ok`: 4,688 found and 8,725 written, then paced (`github-deferred`) after 97 steps. It resumes from its saved cursor.
  - `advisories` rows with `source = 'github-repo-advisories'`: **2,885**.
  - GitHub requests: **927 in hour 12** (its share is 1,000), and 927 for 18 Dec in all.
  - New `fix_commits` rows: none yet. The total is still 174,153, the same as after day 4.
- The run's pacing message reads `the GitHub hourly cap is reached (4000)`, but hour 12 had only 2,366 requests. Of
  those, 1,366 were file reads, so the other 1,000 had filled the 1,000 floor pool that non-file requests share.
  `githubRefusal` has no floor-pool case and falls through to `hour-cap`, so the message names the wrong limit (open
  item 6). The guard itself worked: nothing went past 1,000 a reader, or past 1,000 in the floor pool.

GitHub requests for all of 18 Dec, by reader (`github_source_budget`): CVE List 3,932 (at most 1,000 in an hour),
Vulnrichment 1,418 (585), `fix-reach` 1,050 (150), github-repo-advisories 927, GHSA DB 143, PoC-in-GitHub 101, OpenSSF
95, Nuclei 32, Metasploit 3. In all, 13,887 (`github_budget`). No reader passed its 1,000 share in any hour.

## 15. First-load cap raised to 4 M, then restored

#103 reads the staging first-load cap from `TI_FIRST_LOAD_DAILY_CAP_STAGING`. For the queued loads:

1. The line `TI_FIRST_LOAD_DAILY_CAP_STAGING=4000000` was added to the root `.env` (gitignored, not committed), and
   `adf49bf` was deployed at 12:24 → 12:26 with `FIRST_LOAD_DAILY_CAP=4000000`.
2. Chunks that were already deferred stay delayed in the queue until after 00:00, so the GHSA and CPE first loads were
   run again (§12, §13). They loaded at once.
3. When they finished, the line was removed and staging was redeployed at 12:49. The deploy log says
   `TI_FIRST_LOAD_DAILY_CAP_STAGING is unset, dropped`, and the loader is version
   `b53b1820-c548-458c-b3e6-40d56df35dd3`. **Staging is back to the 1,000,000 default.** The root `.env` matches its
   earlier copy.

The deferred chunks of the first GHSA job (11:55) and CPE job (12:03) are still in the queue. They arrive after 00:00 on
19 Dec, at first-load priority, under the restored 1 M cap: about 193,000 units of rows that are already loaded (open
item 7).

## 16. Rows written per step, and the D1 cost

Meter rises (`budget.d1_writes`, 18 Dec):

| Step | Meter before → after | Rise | Rows by the step's own count |
| --- | --- | --- | --- |
| Fill day 3 | 2,013,045 → 2,316,391 | 303,346 | 299,990 units |
| Fill day 4 | 2,316,391 → 2,429,697 | 113,306 | 112,850 units |
| 11:44 → 12:24: MIT load, the deferred first jobs, the 12:00 cycle, repo advisories starting | 2,429,697 → 2,461,354 | 31,657 | MIT 3,438 rows |
| Cap raised: GHSA and CPE re-runs load (with steady writes alongside) | 2,461,354 → 2,664,139 | 202,785 | CPE 154,354 `cpe_products`; GHSA 884 new 2024+ advisories |
| **18 Dec at 12:55** | | **2,664,213** | |

The owner-approved steps (§11–§15) wrote about **0.65 M** units. Those before them on 18 Dec (§9) wrote about 2.0 M.

**Cost.** On the paid plan, about $1 per million rows written beyond the included amount:

| Item | Units | Cost |
| --- | --- | --- |
| The approved steps | about 0.65 M | about **$0.65** |
| All of 18 Dec so far | 2.66 M | about **$2.66** |
| The duplicate chunks due on 19 Dec | up to about 0.19 M | up to about **$0.19** |

These are upper bounds: writes inside the monthly included amount cost nothing.

## 17. Blind hand check of the fix-commit tiers

Files in `handcheck/`:

- `draw.py`, `sample-*.json`: the samples.
- `RULES.md`: the verdict rules.
- `verdicts-*.tsv`: both judges' verdicts with a one-line reason each.
- `precision-*.json`: the numbers below.
- `packets.sha256`: hashes of the packets that were judged.

**Population.** Every staging `fix_commits` row of the tier, read after day 4: gold 112,264 (all `cna_git`), silver
21,178 (12,954 `patch_ref`, 8,224 `advisory`). Each population's sha256 over (vuln_key, repo, ref) is in its sample file.

**Draw.** `random.Random(seed).sample(pop, 100)` over the tier sorted by (vuln_key, repo, ref):

- gold: seed 2026121801, sample 100 `cna_git`.
- silver: seed 2026121802, sample 61 `patch_ref` and 39 `advisory`.

**Packets.** Each sampled row became one text packet:

- the CVE id and description, from the staging lake;
- the commit's repo, sha, message, file list and a capped diff, fetched from the forge.

One packet (s70) could not be fetched. The packets hold third-party text, so they are not committed; only their
sha256 is. The packets carry no grade, origin or confidence, so neither judge knew the tier's rule.

**Judges.** Both judges worked from `RULES.md` alone:

- **Y**: the fix, or a backport of it.
- **P**: partial or companion, such as tests only or a follow-up.
- **N**: not the fix.
- **U**: cannot tell from the packet.

Judge 2 was four fresh-context agents, 50 packets each. Each wrote its verdicts to a file and returned only "done 50".
Judge 1 (this session) judged all 200 packets before opening any judge 2 file.

| Tier | Agreement | Judge 1: Y / P / N / U | Judge 2: Y / P / N / U | Strict precision Y/(n−U) | Wilson 95% |
| --- | --- | --- | --- | --- | --- |
| gold | 100 / 100 | 100 / 0 / 0 / 0 | 100 / 0 / 0 / 0 | 1.000 (both) | **[0.963, 1.000]** |
| silver | 97 / 100 (κ 0.83) | 90 / 2 / 6 / 2 | 91 / 2 / 6 / 1 | 0.918 (judge 1), 0.919 (judge 2) | **[0.847, 0.958]** (judge 1), [0.849, 0.958] (judge 2) |

Silver only where both judges said Y: 89 of 99, precision 0.899, Wilson 95% **[0.824, 0.944]**. Counting P as
correct, the lenient precision is 0.939 [0.873, 0.972].

Silver by origin (judge 1):

| Origin | Sample | Y / P / N / U | Strict precision | Wilson 95% |
| --- | --- | --- | --- | --- |
| `patch_ref` | 61 | 55 / 1 / 3 / 2 | 0.932 | [0.838, 0.973] |
| `advisory` | 39 | 35 / 1 / 3 / 0 | 0.897 | [0.764, 0.959] |

- **The six N rows, where both judges agree:**
  - s4: a clipboard size check against a smartcard null dereference.
  - s8: an LXC fd change against socket permissions.
  - s11: an LXD change against an Incus CVE.
  - s13: a test-only signature update.
  - s83: the Go client of a library whose CVE names the Java library.
  - s91: an E2E key check against a data wipe on account removal.

  Each is a reference to the wrong commit or the wrong product. None is a wrong reading of the right commit.
- **The three disagreements:**
  - s10: U against Y. A fuzzer fix whose tie to the CVE's decode overflow is thin.
  - s27: Y against P. A hardening on top of an earlier fix in the same file.
  - s98: P against Y. A null-byte follow-up to the location-bar check.
- **Lower bounds.** Gold's 95% lower bound is **0.963**. Silver's is **0.847** by either judge, or **0.824** on rows
  where both judges agree.

### How the silver sample failed

Judge 1's strict precision of 90/98, with Wilson 95% lower bound 0.847, counts 8 rows as failures: 6 N and 2 P. The
2 U rows (s70, whose commit could not be fetched, and s10) are left out of the denominator. Every failure is a
reference that points at the wrong commit. None is a right commit misread, a bad sha, or a commit in an unrelated
repository.

| Error type | Rows | Origin | What the row links |
| --- | --- | --- | --- |
| **Right repository, different commit** | 4 (N) | 3 `patch_ref`, 1 `advisory` | s4 FreeRDP: a clipboard size check, for a smartcard reader-state null dereference. s8 Docker: an LXC-driver fd change, for world-writable socket permissions. s13 ImageMagick: a test signature update, for a divide-by-zero. s91 Nextcloud Android: an E2E key check, for an incomplete wipe on account removal. |
| **Sibling product's repository** | 2 (N) | 2 `advisory` | s11 LXD, for an Incus CVE (the fork). s83 SAP `cloud-security-client-go`, for a CVE in the Java library of the same family. |
| **Companion commit, not the fix** | 2 (P) | 1 `advisory`, 1 `patch_ref` | s45 Glance: the merge that adds only the release note for the qcow2 fix. s98 Nextcloud server: a null-byte follow-up to the location-bar check (judge 2 said Y). |

By origin:

- `patch_ref`: 4 failures in 59 judged (3 N, 1 P).
- `advisory`: 4 failures in 39 judged (3 N, 1 P).

Neither origin is clearly worse at n = 100. Their Wilson intervals overlap: 0.838–0.973 for `patch_ref`, 0.764–0.959
for `advisory`.

What the error types point to:

- **Right repository, different commit.** The reference lists several commits from one release, often for several
  CVEs. Docker 1.0.1 and FreeRDP's multi-CVE releases are examples. A row is made for each commit, so the CVE also gets
  the commits of its sibling bugs. Checking that the commit message or diff names the CVE's component would catch
  these, but not cheaply.
- **Sibling product's repository.** The advisory links a related project's fix (fork, or same vendor, other language).
  Matching the repository against the CVE's affected product would catch these.
- **Companion commit.** The commit is a release note or a follow-up. These are harmless for "is it fixed", but they
  are not the fix.

None of the six N rows is gold-shaped. They come from NVD and advisory reference lists, not from a CNA git reference,
which is consistent with gold's 100/100.

## Open items

1. **CVE List narrowing:** a range of more than 250 commits still goes to the archive, because `compare.commits[0]` is
   the oldest of the last 250 commits, not the base's child (§4). Each such archive load also settles CVE List on an
   old narrowed head. The fix would narrow to the base's first child (for example from the commit list, or by paging
   compare) so that the commit path covers it. Until then a missed cycle can still send CVE List to codeload.
2. **CVE List lag:** at 10:28 it was 312 commits (about 2 days) behind `main`, catching up at one 1,000-request share an
   hour on the `:20` ticks plus the 3-hour cycles. Health says `live` throughout. Check at the 12:00 and 15:00 cycles
   that the cursor reaches the tip.
3. **Ubuntu's 173,129-row run** (§9, about 583,000 units) took 18 Dec past the 1.6 M line, after CVE List's two archive loads (about 510,000) and fill day 2 (300,000). Find out why its 09:00 run wrote in the
   Worker instead of as a job.
4. The fair share on a backlog like OpenSSF's of hour 00 was not seen: that backlog was gone before the deploy (§6).
   CVE List's catch-up showed the same mechanism (share reached, paced, skipped, resumed).
5. `fix-commits-backfill-cve` days 3 and 4 ran on 18 Dec by the owner's decision (§11), so the walk is `done`. The
   separate run planned for 00:20 on 19 Dec has nothing left to fill.
6. **`githubRefusal` names the wrong limit:** a refusal by the 1,000 floor pool (non-file requests) is reported as
   `the GitHub hourly cap is reached (4000)` (§14). Add a `floor-pool` case so the run's message names the floor pool.
7. **Duplicate first-load chunks on 19 Dec:** the deferred chunks of the first GHSA and CPE jobs arrive after 00:00
   and load rows that are already in place, up to about 193,000 units against 19 Dec's 1 M first-load cap (§15).
8. **#102 recovery** (Ubuntu 52,060 missing and 1,769 stale package rows; GHSA 68 missing and 4 stale; CVE List 17
   stale) waits for #101 and #102 to be merged and deployed. It has not been run.
