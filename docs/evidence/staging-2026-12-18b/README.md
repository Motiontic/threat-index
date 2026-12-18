# Staging after #95: deploy of `4302bfe`, the GitHub fair share, cycles 06:00 and 09:00 (2026-12-18)

Staging was deployed from `main` `4302bfe04b6855fe970abdb570badc1ebfd96164` (#95: a per-source share of the
GitHub hour, a 3,000 file pool and a 1,000 floor, CVE List big commits through the commit and contents API, control
migration 0006). It follows `docs/evidence/staging-2026-12-18/` (#94). Production was not touched, no GitHub
Actions ran, and no `fix-commits-backfill-cve` fill was started (day 3 is a separate run at 00:20 on 19 Dec).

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
5. `fix-commits-backfill-cve` day 3 runs separately at 00:20 on 19 Dec. The 18 Dec meter does not affect it, since the
   budget resets at 00:00.
