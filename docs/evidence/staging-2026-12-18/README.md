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

## Open items

1. `fix-commits-backfill-cve` fill days 2–4 (`cve-list` records 59,996 → 112,264, then NVD `patch_ref`) start
   after 2026-12-18 00:00, one a day, until `counts.json` says `done: true`.
2. The GitHub token is shared with something that spent about 3,400 requests in three hours (§5).
3. Reachability will likely spend its 8,000-request total before every silver row is checked (§3).
4. The raw.githubusercontent.com failures and the health-rule gaps are fixed in #93, which is not part of this deploy.
