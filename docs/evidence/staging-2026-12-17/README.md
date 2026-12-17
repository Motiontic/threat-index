# Staging after the 17 Dec fixes: deploy of `50b42a6`, jobs, and one 3-hour cycle (2026-12-17)

Staging was deployed from `main` `50b42a6b46c2eed2a4f89bc6b3e55b208514f5b1` (Witness MTI-0 attempt 4, green on that
commit). The deploy carries #86 (fix sources from the CVE List), #87 (broken feeds), #88 (GitHub stop per host) and
#89 (EPSS and Vulnrichment). Production was not touched, and no GitHub Actions ran. `main` has moved on since
(`d683f19`, #91), and #91 is **not** on staging.

Times are UTC. "t0" is the snapshot taken right after the deploy (about 16:00). "t1" is the snapshot after the
18:00 collector cycle, taken at 18:52. Every D1 number comes from a read-only query:

```sh
# from a checkout of 50b42a6 after `pnpm deploy:staging` has generated apps/api/wrangler.deploy.jsonc
./node_modules/.bin/wrangler d1 execute <db>_staging --remote --json \
  -c apps/api/wrangler.deploy.jsonc --env staging --command "<SQL>"
```

The SQL for each number is quoted next to it, or listed in "Queries" at the end.

## 1. Deploy

The deploy followed `docs/deploy.md` "Staging". It ran from a clean detached worktree at `50b42a6`, and the script
checked that the commit is an ancestor of `origin/main`. Then it ran `pnpm install --frozen-lockfile` and
`pnpm deploy:staging`, which exited 0 at 15:52.

- Two values were missing from the owner's `.env` and were added there, and nowhere else:
  - `TI_CLERK_PUBLISHABLE_KEY_STAGING`, taken from the HTML the live staging site served. It is a `pk_test_` key,
    its decoded host is `TI_CLERK_ISSUER_STAGING`'s host, and it equals the live `ti-web-staging` Worker's
    `CLERK_PUBLISHABLE_KEY` var.
  - `TI_ADMIN_USER_IDS`, reused from the live `ti-web-staging` Worker's plain-text `ADMIN_USER_IDS` var.
- Health checks:
  - `curl https://ti-api-staging.intraface.workers.dev/v1/health` returned `{"ok":true}`.
  - The site returned 200 (the deploy script's own check: "is serving HTML").
- Worker versions:

  | Worker | Version |
  | --- | --- |
  | ti-loader-staging | `523c23b2-946a-4f58-83c0-c122a4b8b6b1` |
  | ti-notify-staging | `4e6f1751-603d-444c-8f0d-70c4a72a31a1` |
  | ti-api-staging | `458e627e-85eb-420b-8d7f-24266148e7e3` |
  | ti-collector-staging | `d3a331ae-152f-4f74-942e-37bee5e4f7b6` |
  | ti-mcp-staging | `c60c7cf0-206d-4d77-bd2f-3acf64e256e6` |
  | ti-web-staging | `f2b9e986-619d-4d8d-86b4-4d75c6a84515` |

### Migrations

Query: `SELECT name, applied_at FROM d1_migrations ORDER BY id`, run on each `_staging` database.

| Database | Applied by this deploy | Full list (applied_at) |
| --- | --- | --- |
| ti_control | **0004_github_host_stop** (15:51:55) | 0001 (11-23), 0002 (11-27), 0003_github_budget (12-05), 0004 |
| ti_vulns | none | 0001, 0002, 0003, 0004_epss_vulnrichment (12-17 07:57, applied earlier by `pnpm preview --migrate`) |
| ti_advisories | **0007_fix_origin** (15:51:59) | 0001–0005, 0006_fix_commits (12-05), 0007 |
| ti_signals | none | 0001–0005 |
| ti_world | none | 0001–0002 |
| ti_users | none | 0001–0006 |

### E2B template

The deploy does not build the template. It was rebuilt with
`E2B_API_KEY=… node e2b/build-template.mjs threat-index-jobs-staging` from the same checkout:

- template id `fglgiheoao9xit4l8ar4`
- build `6a37b0da-b628-441b-bf61-c7c00e6cb6f5` (16th build), finished 15:54

### Job secret

The staging `JOB_HMAC_SECRET` was not in the owner's `.env`. With the owner's approval, a new value
(`openssl rand -hex 32`) was set on `ti-api-staging` and `ti-collector-staging`, the only two staging Workers that
hold it. It is stored in the owner's `.env` as `JOB_HMAC_SECRET_STAGING`. E2B sandboxes receive only a per-job
derived key. No job was in flight when the secret changed, and an `echo` round trip
(`01MA2CDG9EC8E2H1FZRBPA1JH3`) completed with the new value.

## 2. Jobs run once

Each job was started with `JOB_HMAC_SECRET=… pnpm --filter @ti/e2b-jobs start-job -- --api <staging api> …`.
Statuses come from `SELECT id, kind, source_id, status, created_at, finished_at, error FROM jobs WHERE created_at >= '2026-12-17T16:00'`
on `ti_control_staging`.

| Job | Id | Start → end | Result |
| --- | --- | --- | --- |
| `epss-diff --source epss` | `01MA2CE3JXTZBJ9358VX31C1WM` | 16:12:47 → 16:21:36 | complete |
| `first-load --source cisa-vulnrichment --url …/archive/67d1dde….tar.gz` | `01MA2CE5ZRDAKXPKMMPV612422` | 16:12:50 → 16:20:27 | complete (see the cursor note below) |
| `fix-commits-backfill-cve --dry-run` | `01MA2CE7KNE3AG5PWGFF9EBN1R` | 16:12:51 → 16:15:16 | complete |
| `fix-commits-backfill-cve` (fill, day 1) | `01MA2D1GAQXW30MV0BT7A2WN2M` | 16:23:23 → 16:27:10 | complete |
| Advisory reachability check (guard b) | — | — | **not run: not built at `50b42a6`** (`docs/fix-commits.md`: "Nothing in MTI checks it yet"). It is being built separately. |

- **Dry-run counts** (`jobs/01MA2CE7…/counts.json` in R2):
  - Records: 21,352 kernel CNA records and 447,772 NVD records. 56,244 of them carry a fix.
  - Refs: 112,264 `git_range` (kernel), 84,907 NVD `ref_fix` and 5,393 NVD `pr`.
  - Skipped: 36 bad SHAs; 312 CVEs have no date (`noDate`).
  - Grades since 2024: **gold 112,264**, silver 7,041, ungraded 7,475.
  - At the 300,000-unit daily cap the walk takes **4 days** (`remainingEstimate.days`).
  - #86's PROOF predicted 112,225 `cna_git` rows, and this dry run found 112,264.
- **The Vulnrichment cursor came from the cron, not from the manual job.** The manual first-load wrote rows but
  set no cursor: `start-job` sends no `cursor`, and ti-api commits only the target cursor from the request. So the
  18:00 tick saw no cursor and ran a second first-load (18:00:15 → 18:08:16), which set the cursor to `9c9ec7b`.
  The same ~240k rows were written twice that day. Next time, let the tick do the first load, or start it with a
  cursor.

## 3. Source health after one cycle

Sources: `GET /v1/sources` at t0 and t1 (`health`, `lastSuccess`, `freshnessTargetHours`). Lag is measured from
`lastSuccess` to 18:52.

| Source | t0 health | t1 health | Last success | Lag / target | Cursor t0 → t1 |
| --- | --- | --- | --- | --- | --- |
| Ubuntu | failing | **live** | 18:23 (big-file complete) | 0.5 h / 6 h | `2026-11-24T14:53:27` → `14:54:30` |
| Red Hat | failing | **live** | 18:06 (big-file complete) | 0.8 h / 6 h | `2026-12-11T17:38:18` → `17:58:10` |
| OpenSSF malicious | failing | failing | 2026-12-07 18:01 | 240.8 h / 6 h | `5266c4b`, unchanged |
| CWE | failing | failing | never | — / 336 h | — |
| Nuclei | failing | **live** | 18:05 (big-file complete) | 0.8 h / 6 h | `d9f0022` → `193fbb7` |
| JVN | live | live | 14:51 | 4.0 h / 48 h | etag, unchanged (daily) |
| CVE List | failing | failing | 2026-12-16 06:08 | 36.7 h / 6 h | `35a940a`, unchanged |
| PoC-in-GitHub | failing | failing | 2026-12-16 06:00 | 36.9 h / 6 h | `c953387`, unchanged |
| EPSS | behind | behind | 16:21 (epss-diff) | 2.5 h / 48 h | — |
| CISA Vulnrichment | failing | failing | 18:08 (first-load) | 0.7 h / 6 h | none → `9c9ec7b` |

Totals across all sources: **live 25 → 28, failing 12 → 9**, behind 1 → 1, not-built 9, off 8.

Why each one that did not recover is still down:

- **CVE List, OpenSSF malicious, PoC-in-GitHub** (and Metasploit, GitHub Advisory DB): the 18:00 run of `cve-list`
  got a **429 from raw.githubusercontent.com** at 18:00:13. That stopped that host until 2026-12-18 00:00, and every
  later raw-file fetch was refused. #88 worked as designed: only raw.githubusercontent.com stopped, with no `*` row
  and no api.github.com stop. GitHub Advisory DB's compare call on api.github.com succeeded, and its cursor moved to
  a `{base, head}` pair at 18:01:49 before the raw fetches were refused. Since #88, raw requests carry the token,
  yet the 429 came on the first raw fetch of the cycle.
  - **Likely cause (not proven):** raw.githubusercontent.com limits by IP, and Cloudflare Workers share their
    egress IPs, so the token does not help.
  - **Consequence:** at most one useful cycle a day (the 00:00 one, after the stop expires).
  - The fix for OpenSSF's id-less placeholders (#87 R4) has not run on real data yet.
- **CWE:** the version check now passes (#87 R5): the run ended `heavy` instead of "version not found". But the
  `big-file` job failed with `cwe: unexpected root element <M>, want Weakness_Catalog or Attack_Pattern_Catalog`.
  - **Likely cause:** the source URL is `cwec_latest.xml.zip`, and the job's download (`e2b/jobs/src/lib/download.ts`)
    unpacks only `.gz`. So the zip bytes reach the XML parser, which takes a stray `<M` for the root element.
  - #87 tested the parser on the unzipped `cwec_v5.1.xml` only, so this path was never exercised.
- **Red Hat is "live", but it is not catching up.** The cursor moved one document (`2024/cve-2024-28752.json` →
  `2025/cve-2025-55163.json`).
  - The collector handed that single over-size document to E2B as its own `big-file` job (request reason
    "2025/cve-2025-55163.json is over the size limit", `jobs/01MA2JJGCYX3ZWKNPH19VD8FR7-0/request.json`). The job
    wrote 3 rows.
  - Upstream `changes.csv` still has **3,097 changes** newer than the cursor.
  - The R3 fix (32 MiB limit in E2B) works for that document, but at one over-size document per 3-hour cycle the
    kernel VEX backlog will not clear.
  - "Live" here means "a sync completed within 6 h". It does not mean "caught up".
- **Ubuntu is "live" and catching up.** The R2 fix works: the job completed instead of overflowing the call stack.
  - The cycle consumed 10,000 changes (`modified_id.csv` rows newer than the cursor: 50,537 → 40,537).
  - Advisories went from 2,736 to 7,886.
  - At 10,000 changes per cycle, about 4 more cycles (~12 h) to catch up.
- **EPSS shows "behind", but it is fresh.** `lastSuccess` (16:21) counts the `epss-diff` job. The health query
  (`SOURCE_HEALTH_QUERIES` in `packages/core/src/source-health.ts`) counts only `first-load`/`big-file` jobs, so
  for health EPSS has no success in 200 days. This is a health-rule gap between #87 and #89; the data itself is
  loaded (§4).
- **Vulnrichment shows "failing", but its own load completed.** `CARRIED_BY` in `source-health.ts` still maps
  `cisa-vulnrichment` → `cve-list`, so it shows CVE List's state. #89 gave it its own git pull and its own jobs,
  so the mapping is out of date.

## 4. Rows vs upstream

| Source | Rows t0 | Rows t1 | Upstream | Query / upstream read |
| --- | --- | --- | --- | --- |
| Ubuntu | 2,736 advisories | **7,886** | `modified_id.csv` 81,133 lines; 40,537 newer than the cursor | `SELECT source, COUNT(*) FROM advisories WHERE source IN (…) GROUP BY source`; `curl https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/modified_id.csv` |
| Red Hat | 31,176 | 31,177 | `changes.csv` 82,858 lines; 3,097 newer than the cursor | same; `curl https://security.access.redhat.com/data/csaf/v2/vex/changes.csv` |
| OpenSSF malicious | 226,103 | 226,103 | 242,695 JSON at `e8b373c` (#87); head is now `5e33df4` | same; `git ls-remote` |
| CWE | 0 techniques | 0 | 957 non-deprecated weaknesses in v5.1 (#87) | `SELECT framework, COUNT(*) FROM techniques GROUP BY framework` (atlas 236, attack 706, capec 559; no cwe) |
| Nuclei | 2,780 detection signals (2,774 CVEs) | 2,782 (2,776 CVEs) | 4,090 `*/cves/*.yaml` files (4,085 CVEs) at `193fbb7` | `SELECT source, kind, COUNT(*), COUNT(DISTINCT vuln_key) FROM signals …`; GitHub tree API, recursive, not truncated |
| JVN | 3,945 | 3,945 | RSS update feed, not a full mirror | same advisories query |
| CVE List | 466,156 vulns | 466,354 | NVD yearly feeds: 447,772 records (dry run `counts.json`) | `SELECT COUNT(*) FROM vulns` |
| PoC-in-GitHub | 20,348 poc signals (9,044 CVEs) | same | 13,009 `YYYY/CVE-*.json` at the stored cursor `c953387`; head is now `34bb08c` | signals query; GitHub tree API |
| EPSS | 0 | **429,432** `epss` rows; 58,158 `epss_history` | **429,432** rows for score date 2026-12-17 (`epss_days.upstream_rows`, 0 bad rows, model v2026.06.15) | `SELECT COUNT(*) FROM epss`, `SELECT * FROM epss_days` |
| CISA Vulnrichment | 0 | **239,588** `vulnrichment` rows | 240,165 files measured on 17 Dec (#89) at an earlier commit | `SELECT COUNT(*) FROM vulnrichment` |

Notes on the table:

- **Nuclei:** #87 counted 5,074 CVE templates at `8433345`; the count above uses the source's own include glob
  at the new head. The gap between templates and signals is about 1,309 CVEs, and its cause is still unverified
  (#87: "possibly signals are kept only for CVEs already in the index").
- **EPSS:** `epss_days` has one row (2026-12-17, `written` 487,590). The 14-day history backfill shows up as
  58,158 `epss_history` rows, not as extra `epss_days` rows.

## 5. GitHub request guard

Queries on `ti_control_staging`: `SELECT 'global', until, reason, at FROM github_stop UNION ALL SELECT host, until, reason, at FROM github_host_stop`,
and `SELECT hour, requests, rate_remaining, rate_limit FROM github_budget WHERE hour >= '2026-12-17T00' ORDER BY hour`.

- **Stops:**
  - One new stop: host `raw.githubusercontent.com`, "status 429 from raw.githubusercontent.com", at 18:00:13,
    until 2026-12-18 00:00.
  - The old global `github_stop` row (429 at 00:00:26) is still stored, but nothing reads it since 0004.
  - No 403 and no api.github.com stop.
- **Requests per hour:**

  | Hour | Requests | Rate remaining / limit |
  | --- | --- | --- |
  | 00 | 23 | 4,975 / 5,000 |
  | 03, 06, 09, 12, 14, 15 | 0 (all refused by the old global stop) | — |
  | 18 | **59** | 4,844 / 5,000 |

  Well under the 4,000-an-hour cap. The 8,000-request reachability run did not happen.

## 6. Fix commits

Queries on `ti_advisories_staging`:

- AC 17: `SELECT COUNT(DISTINCT vuln_key) FROM fix_commits WHERE vuln_key LIKE 'CVE-%' AND published >= '2024-01-01' AND confidence IN ('high','medium')`
- Grades: `SELECT origin, grade, COUNT(*), SUM(reachable IS NULL), SUM(reachable=1), SUM(reachable=0), SUM(own_record=1) FROM fix_commits GROUP BY origin, grade`
- Refs: `SELECT source, COUNT(*), SUM(cves IS NULL) FROM fix_refs GROUP BY source`

| Measure | Before (#80 evidence, 16 Dec) | t0 (after 0007) | t1 (fill day 1) |
| --- | --- | --- | --- |
| AC 17 (target ≥ 9,000) | 11,916 | 11,836 | **23,569** |
| CVEs since 2024 with a gold or silver row | — | 4,302 | 16,035 |
| Gold rows | (advisory high counted as gold in #80) | **0** | **59,996**, all `cna_git` |
| Silver rows | — | 7,986 advisory | 7,986 advisory, 0 `patch_ref` so far |
| Ungraded advisory rows | — | 37,736 | 37,736 |
| `reachable` | — | NULL on every row | NULL on every row (no checker) |
| `own_record = 1` | — | 0 | 0 |
| `fix_refs` advisory rows with `cves` NULL | — | 58,861 of 58,861 | 58,861 of 58,861 |

- AC 17 fell by 80 at t0 because 0007 deleted the short-SHA rows. It then roughly doubled with the kernel rows.
- Day 1 of the fill walked part of the `cve-list` records: 59,996 of the dry run's 112,264 gold rows. NVD
  `patch_ref` rows come after all `cve-list` records in the walk order, so silver `patch_ref` rows arrive on
  days 2–4.
- **No advisory row can become gold yet.** Guard (a) needs `fix_refs.cves`, which is NULL until the #80 backfill
  re-parses each record; #91, merged after this deploy, adds that. Guard (b) needs the reachability checker.

## 7. Homepage count as served

`curl https://ti-web-staging.intraface.workers.dev/` and grep for `Updated every 3 hours`:

- t0: "Updated every 3 hours from **25** live public sources, **17** more coming"
- t1: "Updated every 3 hours from **28** live public sources, **17** more coming"

#87's preview had 25 live and 12 failing; the served count now matches `/v1/sources` (28 live). "Coming" is 17:
9 not built plus 8 off.

## Before / after

| | Before (#86 / #87 PROOF, t0) | After one cycle (t1) |
| --- | --- | --- |
| Live / failing sources | 25 / 12 | **28 / 9** |
| Ubuntu | job fails ("Maximum call stack size exceeded"), 2,736 rows | **job completes**, 7,886 rows, 40,537 changes left |
| Red Hat | job fails ("every document was over the size limit") | **job completes**, but 1 document per cycle; 3,097 left |
| Nuclei | stopped by the GitHub guard | **live**, cursor at `193fbb7` |
| CWE | "version not found" | version found; **job fails**: zip not unpacked |
| OpenSSF / CVE List / PoC-in-GitHub | stopped by the global GitHub stop | **still stopped**: raw.githubusercontent.com 429 at 18:00 |
| EPSS rows | 0 | **429,432** (equals upstream) |
| Vulnrichment rows | 0 | **239,588** (upstream ~240,165) |
| Gold fix commits | 0 (advisory high moved to silver) | **59,996** (day 1 of 4; 112,264 expected) |
| AC 17 | 11,916 | **23,569** |
| Reachability | not built | not built, not run |
| Homepage | 25 live, 17 coming | 28 live, 17 coming |

## Open items

1. **raw.githubusercontent.com 429** on the first raw fetch of the cycle, with the token attached. It keeps CVE
   List, OpenSSF, PoC-in-GitHub, Metasploit and GitHub Advisory DB to at most one useful cycle a day. Needs a
   decision: read files through the API (contents or blobs) instead of raw, or retry raw after a short back-off
   instead of stopping the host for the rest of the day.
2. **CWE:** unpack `.zip` downloads in the E2B `file` shape, or point the source at an unzipped file.
3. **Red Hat backlog:** one over-size document per cycle. Batch the over-size documents into one E2B job, or hand
   the rest of the change list to E2B once one document is over the limit.
4. **Health rule:**
   - count `epss-diff` as a success for EPSS;
   - drop `cisa-vulnrichment` from `CARRIED_BY`;
   - consider a `behind` state for a cursor far behind upstream (Red Hat, Ubuntu), since "live" now hides it.
5. **Manual first loads set no cursor** (`start-job` sends none), so the next tick loads the source again.
6. Run the `fix-commits-backfill-cve` fill once a day until `done: true` (3 more days).
7. Deploy #91 to staging and run its `own_record` backfill. Then the reachability checker, once built.
8. Production still runs the 30 Nov build; none of this is there.

## Queries

The snapshot script ran the following queries at t0 (`since = 2026-12-17T00:00`) and at t1
(`since = 2026-12-17T17:59`):

- `ti_control`:
  - `SELECT source_id, status, started_at, finished_at, found, written, error FROM runs WHERE started_at >= :since AND source_id IN (…)`
  - `SELECT kind, source_id, status, created_at, finished_at, error FROM jobs WHERE created_at >= :since`
  - `SELECT source_id, kind, value, updated_at FROM cursors WHERE source_id IN (…)`
  - the `github_stop` / `github_host_stop` and `github_budget` queries in §5
- `ti_advisories`:
  - `SELECT source, COUNT(*), MAX(modified) FROM advisories WHERE source IN ('ubuntu','red-hat','openssf-malicious-packages','jvn','cve-list') GROUP BY source`
  - the `fix_commits` / `fix_refs` queries in §6
- `ti_signals`:
  - `SELECT source, kind, COUNT(*), MAX(first_seen) FROM signals WHERE source IN ('nuclei-templates','poc-in-github','cisa-vulnrichment') GROUP BY source, kind`
  - `SELECT source, COUNT(DISTINCT vuln_key) FROM signals WHERE source IN ('nuclei-templates','poc-in-github') GROUP BY source`
- `ti_world`: `SELECT framework, COUNT(*) FROM techniques GROUP BY framework`
- `ti_vulns`:
  - `SELECT (SELECT COUNT(*) FROM vulns), (SELECT COUNT(*) FROM epss), (SELECT MAX(modified) FROM epss), (SELECT COUNT(*) FROM epss_history), (SELECT COUNT(*) FROM vulnrichment), (SELECT MAX(fetched_at) FROM vulnrichment)`
  - `SELECT * FROM epss_days`
- R2: `wrangler r2 object get threat-index-staging/<key> --remote --pipe` for
  `jobs/01MA2CE7KNE3AG5PWGFF9EBN1R/counts.json` and `jobs/01MA2JJGCYX3ZWKNPH19VD8FR7-0/request.json`.

Nothing was written to D1 or R2 by these reads. Production was neither read nor written.
