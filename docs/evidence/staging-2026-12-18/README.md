# Staging after #90 and #91: deploy of `d683f19`, the own_record backfill, reachability, one 3-hour cycle (2026-12-17/18)

Staging was deployed from `main` `d683f19dbd861df6efb2331cb6b807fda0817dbd` (#90 reachability check, #91 own_record
round 2 and the GitHub 403 rule). It follows `docs/evidence/staging-2026-12-17/` (#92), which measured the deploy of
`50b42a6`. Production was not touched, and no GitHub Actions ran.

Times are UTC, on 2026-12-17 unless a date is given. Every D1 number comes from a read-only query, run as in #92:

```sh
# from the clean checkout of d683f19, after `pnpm deploy:staging` has generated apps/api/wrangler.deploy.jsonc
./node_modules/.bin/wrangler d1 execute <db>_staging --remote --json \
  -c apps/api/wrangler.deploy.jsonc --env staging --command "<SQL>"
```

## 1. CI and deploy

- **Witness:** `witness base-deploy --project MTI` started MTI-0 attempt 5 at 19:00. Its build log shows
  `ti-ci: commit d683f19dbd861df6efb2331cb6b807fda0817dbd`, `runner from main d683f19…`, `gate files: same as main`
  and `ti-ci: all 6 steps passed` (node, lint, no-fetch, typecheck, test, test-workers). It was ready at 19:04.
- **Deploy:** run from a new clean detached worktree at `d683f19`, following `docs/deploy.md` "Staging". The script
  checked `HEAD` = the commit, that it is an ancestor of `origin/main`, and that the tree was clean. Then it ran
  `pnpm install --frozen-lockfile` and `pnpm deploy:staging`, which exited 0 at about 19:06.
- **Health:** `/v1/health` returned `{"ok":true}`, and the site served HTML (the deploy script's checks).
- **Migrations** (`SELECT name, applied_at FROM d1_migrations`):
  - `ti_control`: **0005_fix_reach_spend** at 19:05:20
  - `ti_advisories`: **0008_fix_reach** at 19:05:24
  - The other databases had none pending.
- **Worker versions:**

  | Worker | Version |
  | --- | --- |
  | ti-loader-staging | `1c52a77d-c55c-4279-bf87-b069af414f4d` |
  | ti-notify-staging | `f2c68a6d-2224-4741-aec2-c8a32bde5b80` |
  | ti-api-staging | `fd488adf-629b-490b-bf34-d7e6a31d0c6c` |
  | ti-collector-staging | `ed79ce61-8815-48ab-adff-a04ec000f4d3` (crons include `20 * * * *`) |
  | ti-mcp-staging | `80d810ed-489c-4111-9bc5-29ca5e926e60` |
  | ti-web-staging | `c5676215-c7ed-451b-8637-8c577bd63ada` |

- **E2B template:** the deploy does not build it, and #91 changed `fix-commits-backfill` (`WALK_ROUND = 2`). So
  `node e2b/build-template.mjs threat-index-jobs-staging` was run from the same checkout: template
  `fglgiheoao9xit4l8ar4`, build `292424fb-aa80-4f4a-9283-c32bb908c695`, finished 19:07.

## 2. own_record backfill (round 2)

The job was started by hand at 19:09 with
`JOB_HMAC_SECRET=… pnpm --filter @ti/e2b-jobs start-job -- --api <staging api> --kind fix-commits-backfill --no-wait`.

- **Job:** `01MA2PGRDQQ577VKQ9QJ06CTYK`, 19:09:00 → 19:16:06, `complete`.
- **`counts.json`** (`jobs/01MA2PGR…/counts.json` in R2):
  - `pass: "done"`, `complete: true`, `remainingEstimate: {units: 0, days: 0}`. One run finished the round.
  - `records` 61,973, `recordsWithFixes` 36,854.
  - `writes` **297,210** estimated units (under the 300,000 daily cap), of which `derivedUnits` 178,326.
  - `skipped`: 419 bad SHAs, 7 `INTRODUCED` refs, 0 over the cap.
- **`fix_refs.cves`**, from `SELECT source, COUNT(*), SUM(cves IS NULL), SUM(cves=1), SUM(cves>1), SUM(cves=0) FROM fix_refs GROUP BY source`:

  | Source | Rows | `cves` NULL before → after | 1 CVE | 2+ CVEs | 0 CVEs |
  | --- | --- | --- | --- | --- | --- |
  | github-advisory-db | 37,840 | 37,973 → **0** | 35,382 | 325 | 2,133 |
  | osv | 20,807 | 20,888 → **14** | 15,052 | 114 | 5,627 |

  The 14 rows still NULL are under the 296 that #91's PROOF expected (records no longer in the zips). The row counts
  fell slightly (37,973 → 37,840 and 20,888 → 20,807) because the walk also applied upstream changes since the
  last load.
- **`own_record`** on advisory `fix_commits` rows:

  | Grade | Rows | `own_record = 1` | `own_record = 0` |
  | --- | --- | --- | --- |
  | silver | 8,224 (was 7,986) | **8,152** | 72 |
  | none | 38,218 (was 37,736) | **37,994** | 224 |
  | **all advisory** | 46,442 | **46,146** (99.4%) | 296 |

  #91's PROOF measured 46,109 of 46,409 (8,030 of 8,094 silver) in its dry run. The stored result is within 40 rows
  of it. `cna_git` rows keep `own_record = 0`: guard (a) is for advisory rows only, and gold `cna_git` does not
  depend on it.

### D1 write budget

`SELECT day, d1_writes FROM budget`:

| Time | 2026-12-17 meter |
| --- | --- |
| 19:08 (before the job) | 1,102,088 |
| 19:17 (job done, loader draining) | 1,237,087 |
| 19:23 (loader drained) | 1,364,040 |
| 21:50 (after the 21:00 cycle) | 1,426,795 |

The round cost about 262,000 real units (1,102,088 → 1,364,131), under the job's estimate of 297,210.

Why it ran on 17 Dec and not after midnight:

- The day's meter was already over `FIRST_LOAD_DAILY_CAP` (1,000,000) from the EPSS and Vulnrichment loads (#92).
  So `first-load` writes were already deferred for the rest of the day, and the job blocked nothing new.
- Every other write is `steady` priority (incremental runs and `big-file` jobs, `apps/api/src/routes/internal-jobs.ts`),
  which `reserveWrites` counts but never blocks. So the job could not starve the normal cycle.
- Running it on 18 Dec instead would have shared that day's budget with day 2 of `fix-commits-backfill-cve`
  (another ~300,000) and left `first-load` jobs ~400,000 for the day.

The day ended at 1,426,795, over the watchdog's 80% line (1,280,000 of `D1_DAILY_WRITE_LIMIT` 1,600,000), so the
watchdog will flag 17 Dec. That limit is the project's own share of the 50 million monthly writes of Workers Paid,
not a Cloudflare limit. The 21:00 cycle ran as normal (§4).

## 3. Reachability check (guard (b))

The collector's `20 * * * *` cron ran three ticks before 21:50. Read from `fix_reach_spend` and
`github_budget` (ti_control) and `fix_commits` (ti_advisories).

| Tick | GitHub requests | Other hosts | Done by |
| --- | --- | --- | --- |
| 19:20 | 150 | 25 | 19:24:05 |
| 20:20 | 150 | 0 | 20:22:59 |
| 21:20 | 150 | 0 | 21:23:20 |
| **Total** (`fix_reach_spend`) | **450** of 8,000 | **25** of 2,000 | `paused = 0` |

Every tick stayed within its limits: 150 GitHub requests a tick (the per-tick cap), at most 60 to other
hosts, far under the 3,000-of-4,000 hourly line, and ended in under 4 minutes (the tick deadline is 8). The
GitHub guard's hourly counts (`github_budget`) were 150 (hour 19), 150 (hour 20) and 182 (hour 21: 150 from the
tick and 32 from the cycle).

Results (`SELECT reach_status, reach_method, COUNT(*) FROM fix_commits WHERE reach_checked_at IS NOT NULL GROUP BY 1, 2`):

| `reach_status` | Method | Rows | `reachable` |
| --- | --- | --- | --- |
| `default_branch` | github-compare | 331 | 1 |
| `exists` | git-upload-pack | 7 | 1 |
| `off_default` | github-compare | 103 | 0 |
| `missing` | github-compare | 7 | 0 |
| `unsupported` | git-upload-pack | 4 | NULL |
| `error` | git-upload-pack | 2 | NULL (tried again after 7 days) |
| **checked** | | **454** of 8,224 silver | |

- 7,770 advisory silver rows are still to check. At 150 GitHub requests an hour, that is about 52 more hours. The
  job has 7,550 GitHub requests left under its 8,000 total cap, and a 404 costs two requests, so it will likely stop
  before every row is checked. Rows left then wait for the owner to raise `REACH_GITHUB_TOTAL_CAP`.
- **Rows passing both guards** (`own_record = 1 AND reachable = 1`, advisory silver): **338**. No grade changed;
  `ADVISORY_GOLD_CLEARED` is still `false`, and the blind sample comes after more rows are checked.
- `off_default` is 23% of the rows checked so far (103 of 448 with an answer). These are commits on another
  branch, a tag, a fork, or force-pushed away; guard (b) fails them on purpose (`docs/fix-commits.md`).

## 4. The 21:00 cycle

`SELECT source_id, status, … FROM runs WHERE started_at >= '2026-12-17T20:59'` and the same on `jobs`.

- **Big-file and first-load jobs**, all `complete`:
  - osv `big-file` 21:00 → 21:04
  - red-hat `big-file` 21:00 → 21:04
  - nuclei-templates `first-load` 21:00 → 21:05
  - ubuntu `big-file` 21:01 → 21:23
- **Incremental runs `ok`:** cisa-kev (3 found, 9 written), debian (158 / 716), enisa, cisco, bsi-cert-bund,
  cisa-advisories, hibp, sec-edgar; exploit-db `unchanged`.
- **NVD** was still `running` at 21:50 (483 found, 169 written). This is normal: the 15:00 run took until 16:28 and
  the 18:00 run until 19:38.
- **Failed, all with `github-budget: GitHub request to raw.githubusercontent.com refused`:** cve-list,
  cisa-vulnrichment, github-advisory-db, metasploit, openssf-malicious-packages, poc-in-github. This is the
  raw.githubusercontent.com stop from the 18:00 cycle's 429 (#92 §5), which lasts until 2026-12-18 00:00. #93 moves
  these reads to the contents API.
- **Sources** (`GET /v1/sources`): live 28, failing 9, behind 1 (EPSS), not built 9, off 8; the same as after the
  18:00 cycle. The homepage says "Updated every 3 hours from 28 live public sources, 17 more coming".

## 5. GitHub request guard

- **Host stops** (`github_host_stop`): only the existing `raw.githubusercontent.com` stop, at 18:00:13 (before this
  deploy), until 2026-12-18 00:00. **No new stop fired**: none from the reachability ticks, no 403 of any kind, and
  no `api.github.com` stop.
- **Rate remaining** fell faster than MTI spent:

  | Hour | MTI requests | `rate_remaining` / 5,000 |
  | --- | --- | --- |
  | 19 | 150 | 4,618 |
  | 20 | 150 | 3,856 |
  | 21 | 182 | **1,606** |

  MTI sent 482 requests in those three hours, but the token's remaining quota fell by about 3,400. Something else
  uses the same token. The guard stops every GitHub host when 20% (1,000) is left, so at this rate the token's other
  user could stop MTI's GitHub sources and the reachability job for the rest of the hour. **Open:** find who else
  uses the staging token, or give staging its own token.

## 6. Fix commits, before and after

Queries as in #92 §6.

| Measure | t1 of #92 (17 Dec 18:52) | After this run (21:50) |
| --- | --- | --- |
| AC 17 (target ≥ 9,000) | 23,569 | **23,823** |
| CVEs since 2024 with a gold or silver row | 16,035 | **16,144** |
| Gold rows (`cna_git`) | 59,996 | 59,996 (fill day 2 not yet run) |
| Silver advisory rows | 7,986 | **8,224** |
| Ungraded advisory rows | 37,736 | 38,218 |
| `own_record = 1` (advisory) | 0 | **46,146** |
| `fix_refs` advisory rows with `cves` NULL | 58,861 | **14** |
| `reachable` checked | 0 | **454** (338 reachable, 110 not, 6 open) |
| Silver rows passing both guards | 0 | **338** |

## 7. Deploy of #93 (`8603099`) and the next two cycles (2026-12-18)

#93 (CWE zip, GitHub file reads through the contents API, health rule, manual first-load cursor) merged as
`8603099175629a3e11e057c47d30a9c6f3c63917`. It was deployed only after §1–6 were measured.

- **Witness:** MTI-0 attempt 6, from 21:52. Its log shows `ti-ci: commit 8603099…`, `runner from main 8603099…`,
  `gate files: same as main` and `all 6 steps passed` (21:55:43).
- **Deploy:** a new clean detached worktree at `8603099`, with the same checks as §1. `pnpm deploy:staging`
  exited 0 at 21:58. There were no migrations, health was OK, and the site served HTML.
- **Worker versions:**
  - loader `28e6b0ff-fcf3-403a-bd50-3ac1dba0c716`
  - notify `c2c20915-3deb-48f2-828a-8e7328b59212`
  - api `2ed60723-2b8f-476b-b4c1-57200e8f4399`
  - collector `39e6a64e-2f21-4dc4-a7d7-0a38c66e6c86`
  - mcp `5ffd623e-0264-4c87-9f17-05395e2ba8df`
  - web `f259fa34-e22f-46a7-b79e-2a1a2188c552`
- **E2B template:** rebuilt (build `063128dc-47eb-4dfd-83d1-d6ab4ec7db66`), since #93 changed the job download code.

### Jobs started by hand on 18 Dec

- **`fix-commits-backfill-cve`, fill day 2:** `01MA37D8X0DM0SJR08DWT9HKXW`, 00:04 → 00:08, `complete`.
  - `counts.json`: `writes` 299,995 (the daily cap), `done: false`.
  - `remainingEstimate` is `{units: null, days: null}`, so the job gave no day estimate.
- **CWE first load:** `01MA3802S9N62TJY9HGJJCWF5A`, with
  `start-job --kind first-load --source cwe --url https://cwe.mitre.org/data/xml/cwec_latest.xml.zip`.
  - The first try at 00:04 got 429 `too_many_jobs`: ti-api's concurrent-job limit, while the cycle's jobs ran.
  - The retry at 00:14 completed at 00:14:39.
  - `SELECT framework, COUNT(*) FROM techniques` on `ti_world_staging` now reads **cwe 957**, which equals #87's
    count of non-deprecated v5.1 weaknesses.

### The 00:00 cycle (first after #93)

The raw.githubusercontent.com stop expired at 00:00, and since #93 no Worker request goes to that host.

| Source | 21:00 cycle (before #93) | 00:00 cycle | 03:00 cycle |
| --- | --- | --- | --- |
| CVE List | failed (raw refused) | `heavy`: big-file complete 00:26, cursor `5e54f8e` | `heavy`, but **the big-file job failed: "download refused: status 429"** |
| GitHub Advisory DB | failed (raw refused) | `heavy`: big-file complete 00:11 | `heavy`: big-file complete 03:09 |
| CISA Vulnrichment | failed (raw refused) | **ok** (764 found, 188 written), cursor `6c2d81f` | ok (302 found) |
| PoC-in-GitHub | failed (raw refused) | **ok** (5,389 found, 208 written), cursor `ab9e640` | ok (797 found, 21 written) |
| Metasploit | failed (raw refused) | `heavy`: **one first-load job**, complete 00:05; ETag now `"b0fcc226…"` (the blob SHA) | **`unchanged`**, same ETag |
| OpenSSF malicious | failed (raw refused) | **failed at 00:29**: "github-budget: GitHub request to api.github.com refused (hourly cap reached…)", after 1,119 found and 2,155 written | running, cursor moving (`done` 80, `tip` true) |
| CWE | failing (zip not unpacked) | loaded by the manual first load (957) | live |

- **Metasploit's extra heavy job ran exactly once,** as #93's PROOF said it would.
- **OpenSSF hit the guard's hourly cap,** not a stop: `github_budget` hour 00 reads **4,000 requests** (the cap).
  Reading OpenSSF's backlog of changed files one contents call each used the whole hour. That hour's reachability
  tick (00:20) got no requests. It resumed at 03:00 and its cursor is moving.
- **CVE List failed again at 03:00** in its E2B `big-file` job ("download refused: status 429"). E2B downloads still
  go to raw (#93 PROOF, "Contents API limits"), and this 429 came from there. It is not a guard stop (E2B does not
  go through the guard), and the 00:00 job had loaded fine.
- **GitHub host stops:** none new. `github_host_stop` still holds only the expired raw stop of 17 Dec 18:00.
- **GitHub requests per hour:** 4,000 (hour 00), 150 (01), 150 (02), 1,511 (03, until 03:25).
  `rate_remaining` stayed at 2,327 or more.

### Source health

`GET /v1/sources` and the homepage:

| | 21:00 cycle (before #93) | 00:00 cycle | 03:00 cycle |
| --- | --- | --- | --- |
| live | 28 | **35** | 34 |
| failing | 9 | **3** (OpenSSF, Trickest, VCDB) | 3 (**CVE List**, Trickest, VCDB) |
| behind | 1 (EPSS) | 0 | 1 (OpenSSF, catching up) |
| EPSS | behind | **live** | live |
| CISA Vulnrichment | failing | **live** | live |
| Homepage | "28 live … 17 more coming" | "35 live … 17 more coming" | "34 live … 17 more coming" |

### D1 meter on 18 Dec

The meter read **918,739 at 00:49** and **979,108 at 03:25**. The largest part is fill day 2 (~300,000 estimated),
plus the GitHub sources catching up after a day of refusals. That is close to `FIRST_LOAD_DAILY_CAP` (1,000,000),
so later `first-load` jobs on 18 Dec (Nuclei runs one each cycle) will be deferred to 19 Dec. Steady writes are
not blocked.

### Fix commits after fill day 2 and the 03:20 tick

| Measure | 21:50 (§6) | 18 Dec 03:25 |
| --- | --- | --- |
| AC 17 | 23,823 | **33,080** |
| CVEs since 2024 with a gold or silver row | 16,144 | **25,469** |
| Gold (`cna_git`) | 59,996 | **112,264** (= the dry run's total) |
| Silver `patch_ref` | 0 | **4,974** (plus 663 ungraded `patch_ref` PRs) |
| Silver advisory | 8,224 | 8,224 |
| Advisory silver `reachable` = 1 / 0 | 338 / 110 | **899 / 295** |
| Silver rows passing both guards | 338 | **897** |
| `fix_reach_spend` | 450 GitHub, 25 other | **1,200** GitHub, 25 other |

The AC 17 and gold/silver CVE counts were read at 00:50; no CVE fill ran between then and 03:25.

## Open items

1. `fix-commits-backfill-cve`: day 2 ran (§7). Start days 3 and 4 after 00:00 on 19 and 20 Dec, one a day, until
   `counts.json` says `done: true` (its `remainingEstimate` is null, so the number of days left is not known).
2. The GitHub token is shared with something that spent about 3,400 requests in three hours (§5).
3. Reachability will likely spend its 8,000-request total before every silver row is checked (§3).
4. #93 is on staging (§7). The open problems are below.
   - CVE List's E2B `big-file` download still goes to raw and got a 429 at 03:00.
   - OpenSSF's backlog used the whole 4,000-an-hour cap in hour 00, which also starved that hour's reachability
     tick.
5. The 18 Dec D1 meter is near the first-load cap after fill day 2, so first-load jobs wait until 19 Dec.
