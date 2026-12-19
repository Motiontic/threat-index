# Production release runbook: December 2026 (`v2026.12.0`)

This runbook takes production from the 30 Nov 2026 build to `main`. The owner runs every step. Nobody else deploys
production, writes to its D1, R2, KV or Queues, applies its migrations, or starts its jobs. All production figures
below come from read-only commands run on **19 Dec 2026 between 06:45 and 08:00 UTC**:

- `wrangler d1 list`, `d1 migrations list --remote`, `deployments list`, `versions view` and `secret list` (names only);
- `kv key list`, `r2 object get` (two state files) and `SELECT` queries;
- `GET`s on the public API.

Nothing was written to production. Staging figures come from `docs/evidence/` or from read-only `SELECT`s on
staging that day.

Contents:

1. [What changes](#1-what-changes)
2. [Migrations](#2-migrations)
3. [Config](#3-config)
4. [Data after deploy](#4-data-after-deploy)
5. [Owner commands, in order](#5-owner-commands-in-order)
6. [Rollback](#6-rollback)
7. [Risks, ranked](#7-risks-ranked)

## 0. Where production is today

**What production runs.** Every Worker was last deployed on **30 Nov 2026 at 11:32–11:34 UTC** by `wrangler`:

| Worker       | Version now                            |
| ------------ | -------------------------------------- |
| ti-loader    | `4b605600-28b3-4043-babf-fa48be6f495e` |
| ti-notify    | `6d75d891-fe7e-48ca-844d-07a526ead654` |
| ti-api       | `9907d6ab-0fac-41a1-8f34-01fd99d297ae` |
| ti-collector | `cbf088ec-935f-4677-b759-c0fa8a1a12fe` |
| ti-mcp       | `4547ce7f-3b74-4472-95d7-054373f6d45d` |
| ti-web       | `aa0da44d-cabf-4997-a515-753b00be9bfb` |

**Which commit.** The version metadata carries no commit, so the commit is inferred:

- The newest `main` commit before that deploy is **`4076b3d`** (#79, 30 Nov 06:09 UTC). The next `main` commit
  (`1caa4a7`, #80) is from 5 Dec.
- The pending migrations match `4076b3d`. Production has `users/0005` and `users/0006` (#78, 29 Nov), and none of
  #80's.
- The release is therefore **`4076b3d..main`: 30 commits.**

**Production is badly behind.** It is behind on more than code: several feeds have been broken there for weeks.
From `ti_control` (`runs`, `jobs`, `cursors`):

| Source                                                                        | State on production (19 Dec)                                                                                                                                                | Fixed by |
| ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| Ubuntu                                                                        | Every `big-file` job fails with "Maximum call stack size exceeded" (56 failed, 3 timed out since 12 Dec). The cursor has not moved past `2026-11-24T14:53:27` since 28 Nov. | #87      |
| Red Hat                                                                       | Jobs fail with "every document was over the size limit". The cursor is stuck at 15 Dec.                                                                                     | #87, #93 |
| OpenSSF malicious packages                                                    | "osv: missing or unsafe id", plus dead-letters. The cursor has been at 7 Dec since then.                                                                                    | #87      |
| CWE                                                                           | "version not found". Never loaded: `techniques` has no `cwe` rows.                                                                                                          | #87, #93 |
| CISA KEV, Metasploit, Nuclei, PoC-in-GitHub, CISA advisories, HIBP, SEC EDGAR | Runs "dead-lettered after 6 attempts" (the collector running out of memory).                                                                                                | #87      |
| EPSS, CISA Vulnrichment                                                       | `skipped`: not built in the 30 Nov code.                                                                                                                                    | #89      |
| CPE dictionary, MIT AI risk                                                   | `skipped`: not built.                                                                                                                                                       | #97      |
| github-repo-advisories                                                        | Does not exist on production (55 sources, against 56 on staging).                                                                                                           | #99      |

The affected backfill (`lake/state/affected-backfill/state.json`) stopped on 30 Nov with Ubuntu `done: false` at
`UBUNTU-CVE-2020-13323` (15,036 records). Every other source is `done`.

## 1. What changes

There are 30 commits on `main` after `4076b3d`. They are grouped below by what a user sees. PR numbers are the
squash-merged PRs.

### Users see new data and new fields

| PRs                       | Change                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| #80, #86, #91, #104, #106 | **Fix commits.** Each vulnerability's open-source fix commits and PRs, with origin (`advisory`, `cna_git`, `patch_ref`), confidence and grade (gold or silver). A new signed-in route, **`GET /v1/fixes`** (anonymous callers get 401 `sign_in_required`). `fixCommits` is added to `/v1/entries/:id` (full access) and to `/v1/packages`. Gold is kernel CNA git ranges only. Advisory rows stay silver until `ADVISORY_GOLD_CLEARED` is set. |
| #90                       | **Reachability check** of advisory silver fix commits: a new hourly collector cron, `20 * * * *`. Its columns are stored, not served.                                                                                                                                                                                                                                                                                                          |
| #89                       | **EPSS and CISA Vulnrichment.** `epssDetail` (score, percentile, 90-day history) and `ssvc` on entries with full access. `epss` on an entry now comes from the new `epss` table, and falls back to the old `vulns.epss` column until EPSS loads. The MCP `mti_get_entry` tool formats them.                                                                                                                                                    |
| #98                       | **GitHub reviewed advisories from 2024 on** reach D1: withdrawn GHSA-only advisories get their own entry, and a 2024+ advisory makes its entry hot. A manual reload is needed: §4.                                                                                                                                                                                                                                                             |
| #97                       | **New sources** `cpe-dictionary` (NVD product names into `cpe_products`) and `mit-ai-risk` (`airisk` techniques). Both are stored only: no page shows them yet. UK ICO stays unbuilt.                                                                                                                                                                                                                                                          |
| #99                       | **New source `github-repo-advisories`**: maintainer-published advisories of agent-tool repos, with their fix commits.                                                                                                                                                                                                                                                                                                                          |
| #87, #93                  | **Honest source health.** `/v1/sources` gains `health` (`live`, `stored`, `behind`, `failing`, `not-built`, `off`, `paused`) and `freshnessTargetHours`. The homepage's "N live public sources" counts only `live`, so **production's number will fall at first, then rise as the feeds recover.**                                                                                                                                             |

### Feeds that work again or cost less

| PRs        | Change                                                                                                                                                                                                                         |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| #87        | Ubuntu (stack overflow), Red Hat (size limit in E2B), OpenSSF (id-less placeholders), CWE (version), and the collector's out-of-memory dead-letters.                                                                           |
| #93        | CWE zip downloads. Raw GitHub reads go through the contents API (no more raw 429 stopping the host for the day). Health rule fixes. A manual first load sets its cursor.                                                       |
| #88, #95   | **GitHub request guard:** at most 4,000 requests an hour, a 1,000-request share per source, a 3,000 file pool, and a stop per host. CVE List big commits go through the guard.                                                 |
| #101       | No rewrite of unchanged Ubuntu ranges or of re-sent CVE List ADP rows.                                                                                                                                                         |
| #102, #112 | Update jobs stop short at the package cap instead of dropping package rows. A nightly recovery pass (02:30) sends the rows earlier jobs dropped, under `AFFECTED_RECOVER_DAILY_CAP` and a reserve measured from normal writes. |
| #103       | A per-environment first-load cap var (`FIRST_LOAD_DAILY_CAP`; production leaves it unset, so 1,000,000).                                                                                                                       |
| #109, #110 | The hourly continue resumes a deferred first pass. The VCDB planner window is fixed.                                                                                                                                           |

### No production effect

- #85: Witness is the CI.
- #92, #94, #96, #100, #105, #107, #108, #111, #113: evidence and docs only.

### Breaking changes

- **API: none.** Every change is an added route or an added field. No field, route or value was removed or renamed.
  `/v1/fixes` is new: it answered 404 on production on 19 Dec and answers 401 anonymously after the deploy.
- **Behaviour a client can notice:**
  - `/v1/sources` adds `health`, and the homepage count drops (see above).
  - An entry's `epss` can change value once EPSS loads from FIRST's files (`epss` table) instead of the old column.
- **Schema: additive only.** It adds 11 migrations, new tables and new nullable or defaulted columns (§2). No column
  is dropped. `vulns.epss`, `epss_pct`, `epss_date`, `epss_model` and `control.github_stop` stay in place, unused.
  The code of 30 Nov keeps working on the migrated schema, which is what makes a rollback safe (§6).

## 2. Migrations

`wrangler d1 migrations list <db> --remote` on 19 Dec. Pending migrations:

| Database        | Pending, in apply order                                                                                                                          | Tables it touches on production (rows now)                                                                                                                                                                                                              |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ti_control`    | `0003_github_budget`, `0004_github_host_stop`, `0005_fix_reach_spend`, `0006_github_source_share`, `0007_rate_budget`, `0008_budget_bulk_writes` | new tables; `0006` alters `github_budget` (made in `0003`); `0008` alters and updates `budget` (**26 rows**)                                                                                                                                            |
| `ti_vulns`      | `0004_epss_vulnrichment`                                                                                                                         | new tables `epss`, `epss_history`, `epss_days`, `vulnrichment`; `vulns` (467,384 rows) is **not** touched                                                                                                                                               |
| `ti_advisories` | `0006_fix_commits`, `0007_fix_origin`, `0008_fix_reach`, `0009_cpe_products`                                                                     | new tables `fix_refs`, `fix_commits`, `cpe_products`; `0007`/`0008` alter, update and delete only `fix_refs`/`fix_commits`, which `0006` creates empty. `advisories` (645,077), `affected` (603,600) and `package_advisories` (371,003) are not touched |
| `ti_signals`    | none                                                                                                                                             | —                                                                                                                                                                                                                                                       |
| `ti_world`      | none                                                                                                                                             | —                                                                                                                                                                                                                                                       |
| `ti_users`      | none                                                                                                                                             | —                                                                                                                                                                                                                                                       |

**Is each one safe?**

- **Additive.** Every statement is a `CREATE TABLE`, a `CREATE INDEX` or an `ALTER TABLE … ADD COLUMN` with a
  default or NULL. The only data statements are these three, all on small tables:
  - `UPDATE budget SET bulk_writes = NULL` touches 26 rows.
  - `0007`'s `UPDATE fix_commits …` and `DELETE FROM fix_commits …` run on a table `0006` has just created, so on 0
    rows.
- **Fine at production sizes.**
  - No statement rewrites or scans a large table.
  - The one partial index (`fix_commits_reach_todo`) is built on an empty table.
  - Each database's whole batch should take seconds.
  - Staging applied the same files on 1.0 GB `ti_advisories`. Production's is 0.50 GB, and these files never touch
    its big tables.
- **The order is fixed.** Within a database the numbers set the order. Across databases it does not matter, since
  each is independent. `scripts/deploy.mjs` applies them as `ti_control, ti_vulns, ti_advisories, ti_signals,
  ti_world, ti_users`.

**They must land before the Workers deploy.** The new code reads `fix_commits`, `epss`, `vulnrichment`,
`github_budget` and `budget.bulk_writes`. Without them, entry pages, `/v1/fixes`, the GitHub guard and the loader's
meter fail. Because the migrations are additive, the 30 Nov code runs fine on the migrated schema in the meantime.
So applying them first (§5 step 4) and deploying a few minutes later is safe. `pnpm deploy:production` also applies
any still-pending migration before it deploys a Worker, so step 4 is a no-op for it.

## 3. Config

### Vars the deploy needs: the owner's `.env` is missing four

`scripts/wrangler-config.mjs`'s `fillConfig` was run in memory for `production` against the owner's root `.env` (it
reads names only and wrote no file). Production cannot deploy as things stand:

```text
api       FAIL: set TI_CLERK_PUBLISHABLE_KEY, TI_API_URL
notify    FAIL: set TI_EMAIL_FROM, TI_APP_URL, TI_API_URL
collector OK; optional unset: TI_OPS_EMAIL, TI_OPS_EMAIL_FROM
loader, mcp, web OK
```

These four values are in production today, so nothing new is needed. They are plain-text vars of the 30 Nov
versions, not secrets. Copy them into the root `.env` (step 0 shows the command):

| `.env` name                | Take it from                                                                           |
| -------------------------- | -------------------------------------------------------------------------------------- |
| `TI_API_URL`               | ti-api `API_BASE` (the ti-api workers.dev URL)                                         |
| `TI_APP_URL`               | ti-api `SITE_ORIGIN` (`https://mti.motiontic.com`)                                     |
| `TI_CLERK_PUBLISHABLE_KEY` | ti-api `CLERK_PUBLISHABLE_KEY` (a `pk_live_` key; `deploy-web.mjs` refuses `pk_test_`) |
| `TI_EMAIL_FROM`            | ti-notify `EMAIL_FROM`                                                                 |

### Vars the new code adds

| Var                          | Worker    | Production                                                                                                                                                                                                         |
| ---------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `AFFECTED_RECOVER_DAILY_CAP` | ti-api    | Optional, from `TI_AFFECTED_RECOVER_DAILY_CAP`. **Recommendation: leave it unset (600,000)** for the first weeks: Ubuntu's catch-up (§4) already fills the day. Staging runs 1,000,000 (owner decision of 18 Dec). |
| `FIRST_LOAD_DAILY_CAP`       | ti-loader | Not set at the top level on purpose. **Production stays at 1,000,000.**                                                                                                                                            |

The only binding change is the collector's new `20 * * * *` cron (fix-reach). There are no new queues, buckets, KV
namespaces or Durable Object migrations.

### Secrets: nothing new is required

The names from `wrangler secret list` for production and staging match for every Worker. The only exception is
ti-api-staging's `CLERK_PUBLISHABLE_KEY`, which is a secret there and a var in production, by design. The `Env` types
add only the two optional vars above.

| Worker       | Production secrets (names)                                                                                                                                 |
| ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ti-api       | CLERK_SECRET_KEY, CLERK_WEBHOOK_SIGNING_SECRET, E2B_API_KEY, EDGE_HMAC_SECRET, JOB_HMAC_SECRET, MCP_HMAC_SECRET, RESEND_WEBHOOK_SECRET, UNSUBSCRIBE_SECRET |
| ti-collector | E2B_API_KEY, GITHUB_TOKEN, JOB_HMAC_SECRET                                                                                                                 |
| ti-notify    | RESEND_API_KEY, UNSUBSCRIBE_SECRET                                                                                                                         |
| ti-mcp       | MCP_HMAC_SECRET, MCP_STATE_KEY                                                                                                                             |
| ti-web       | CLERK_SECRET_KEY, EDGE_HMAC_SECRET                                                                                                                         |
| ti-loader    | none                                                                                                                                                       |

These are not needed, and neither environment has them:

- `NVD_API_KEY`: NVD and CPE share an unkeyed budget of 5 requests per 30 s (`rate_budget`).
- `GITLAB_TOKEN`.
- `R2_*` (named in a config comment, not read).

**Recommended, not required:** `TI_OPS_EMAIL` and `TI_OPS_EMAIL_FROM`. Production has no `OPS_EMAIL` binding, so the
watchdog's daily report is only logged. The catch-up in §4 will set the watchdog off every day for about two weeks,
and nobody will see it.

### Production caps

| Cap                                         | Value on production                                                              | Where                                                                                                                                                      |
| ------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D1 daily write budget / watchdog line       | 1,600,000 / 1,280,000 (80%)                                                      | `packages/core/src/budget.ts`                                                                                                                              |
| `FIRST_LOAD_DAILY_CAP`                      | 1,000,000 (unset)                                                                | ti-loader. First-load writes stop for the day once the **whole** day's meter reaches it                                                                    |
| `AFFECTED_RECOVER_DAILY_CAP`                | 600,000 (unset), up to 1,280,000                                                 | ti-api. Recovery also stops at `1,280,000 - meter at start - reserve`. The reserve is 200,000 until 3 split days exist, then 200,000–500,000               |
| Update-job package cap                      | 200,000 units a job (`UPDATE_PACKAGE_WRITE_CAP`)                                 | E2B `first-load.ts`                                                                                                                                        |
| fix-commit backfills                        | 300,000 units a day each (`DAILY_WRITE_CAP`)                                     | E2B jobs, their own meters                                                                                                                                 |
| GitHub hourly cap                           | 4,000 requests (`GITHUB_HOURLY_CAP`); stop when 20% of the token's quota is left | `packages/core/src/github-budget.ts`                                                                                                                       |
| GitHub per-source share / file pool / floor | 1,000 / 3,000 / 1,000 an hour                                                    | same                                                                                                                                                       |
| fix-reach                                   | 150 GitHub requests a tick; **8,000 in all** (`REACH_GITHUB_TOTAL_CAP`)          | `apps/collector/src/fix-reach.ts`. The 8,000 was approved for staging; production spends its own 8,000. Pause with `UPDATE fix_reach_spend SET paused = 1` |

### The GitHub token: production probably shares staging's

- **The staging symptom** (`docs/evidence/staging-2026-12-18/README.md` §5): on 17 Dec, staging's token lost about
  3,400 requests in three hours while MTI sent 482. "Something else uses the same token."
- **Production is the likely other user.**
  - The owner's secrets files hold one GitHub token. It is in the production file, and the staging file has none.
  - Production's 30 Nov collector has no GitHub guard. It reads GitHub every 3 hours, and its dead-lettered sources
    (Metasploit, Nuclei, PoC-in-GitHub) retry each message up to 6 times.
  - Its 21:00 cycle on 17 Dec falls in the hour where staging's quota fell fastest.
  - This is not proven. Secret values cannot be read back, so the two cannot be compared.
- **After this deploy it gets worse.** Production gets its own guard. Each environment would then budget up to 4,000
  requests an hour against one 5,000 quota, and both stop at the 20% line. So both lose cycles, and production's
  first `fix-reach` and `github-repo-advisories` passes would compete with staging's CVE List.
- **Recommendation: give production its own token before the deploy.** Use a fine-grained, read-only token with
  public repositories only:

  ```sh
  npx wrangler secret put GITHUB_TOKEN --name ti-collector
  ```

  Or give staging a new one. This is the owner's call. `secret put` writes production, so it is not done here.

## 4. Data after deploy

### What needs filling, and what does it on its own

| Item                                            | How it runs                                                                              | D1 units (estimate)                                                     | Days                                        | Basis                                                                                                                                                                                                                                                       |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- | ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Ubuntu catch-up**                             | Automatic: the 3-hourly `big-file` update job, up to 200,000 package units each          | **≈ 14–18 M**                                                           | **≈ 9–12** (8 jobs a day)                   | Staging's recovery dry run of the same records from the same cursor (`2026-11-24T14:53:27`): 53,829 records, 14,071,282 units. On top of that, Ubuntu's 18 Dec "Convert CVE to OSV" republish, which staging is still draining at about 200,000 units a job |
| Red Hat, OpenSSF, CWE, the dead-lettered feeds  | Automatic                                                                                | ≈ 0.1–0.3 M                                                             | 1–3                                         | Their backlogs since 7–15 Dec                                                                                                                                                                                                                               |
| EPSS first file + 14-day history                | Automatic: `epss-diff` at 14:45                                                          | ≈ 0.55 M                                                                | 1                                           | Staging 17 Dec: 487,590 written, 58,158 history rows                                                                                                                                                                                                        |
| CISA Vulnrichment first load                    | Automatic: the first 3-hour tick (2 never-loaded heavy sources a tick)                   | ≈ 0.25 M                                                                | 1                                           | Staging: 239,588 rows. **Do not start it by hand**: a manual first load set no cursor before #93, and staging loaded it twice                                                                                                                               |
| `cpe-dictionary` first load                     | Automatic: the first tick (no KV override on production)                                 | ≈ 0.2 M                                                                 | 1–2 (first-load cap)                        | Staging: 190,989 rows sent, 154,354 `cpe_products`                                                                                                                                                                                                          |
| `mit-ai-risk` first load                        | Automatic                                                                                | ≈ 3,500                                                                 | 1                                           | Staging: 3,438 rows                                                                                                                                                                                                                                         |
| `github-repo-advisories` first pass             | Automatic, in the Worker, paced by its 1,000-request GitHub share                        | ≈ 15,000                                                                | 1–2                                         | Staging: 4,688 + 1,605 found, 8,725 + 2,532 written; 3,922 advisories                                                                                                                                                                                       |
| **GHSA 2024+ gap** (#98)                        | **Manual** first load of `github-advisory-db` at the current head                        | ≈ 2,000 rows that change (the other upserts are no-ops); ≤ 0.05 M units | 1                                           | `docs/evidence/ghsa-2024-gap-2026-12-18.md` §4–5: 884 `vulns`, 884 `advisories`                                                                                                                                                                             |
| **fix-commits-backfill** (OSV + GHSA)           | **Manual** E2B job, once a day until `pass: 'done'`                                      | ≈ 0.3 M                                                                 | 1–2 (300,000 a day)                         | Staging: 57,726 refs (×5 units estimated); round 2 297,210 estimated / about 262,000 real                                                                                                                                                                   |
| **fix-commits-backfill-cve** (kernel CNA + NVD) | **Manual** E2B job, once a day until `done: true`                                        | ≈ 1.0 M                                                                 | **4**                                       | Staging: 299,995 + 299,995 + 299,990 + 112,850 = 1,012,830 units                                                                                                                                                                                            |
| fix-commits-derive (#104)                       | **Manual** script: read-only dry run, then `--apply` only if it plans rows               | ≈ 0 (≤ 10,000)                                                          | under an hour                               | On production every write path derives `fix_commits` from the start. Staging's apply was 2,009 upserts because #104 came after its fills                                                                                                                    |
| fix-reach                                       | Automatic, hourly                                                                        | ≈ 20,000 (one row per checked commit)                                   | ≈ 2–3 (8,000 GitHub requests at 150 a tick) | `docs/fix-commits.md`                                                                                                                                                                                                                                       |
| **affected-recover** (lost rows)                | **Manual** request with the production job list, then the 02:30 cron while markers exist | GHSA + CVE List: ≈ 1,000. Ubuntu: measured by the dry run (see below)   | 1 + Ubuntu's                                | Staging: GHSA 72 records / 704 units, CVE List 17 / 126                                                                                                                                                                                                     |

**Totals.** Everything but Ubuntu comes to about **2.6 M units** (all of it the release's one-time cost). With
Ubuntu's catch-up it is about **17–21 M**.

**Dollar cost.** D1 bills about $1.00 per million rows written beyond the account's 50 M a month included, which
staging and production share.

- **December so far:** the meters show about 10.3 M (production 1.85 M, staging 8.48 M).
- **Upper bound:** about **$21** if every unit were billable.
- **More likely:** $0–$10. That depends on how much of the Ubuntu catch-up and staging's own writes cross the 50 M
  line in December, since the included amount resets on 1 Jan.
- **Storage:** production's D1 is about 0.83 GB and will grow to about staging's 1.46 GB, so the account stays under
  its 5 GB included.
- **Other costs:** E2B sandbox time (about 10 job-hours in all) and GitHub requests. Neither costs D1.

**Why the Ubuntu catch-up dominates.**

- Production's Ubuntu feed has not loaded since 24 Nov. Every change since then has to pass through update jobs.
  Since #102 they keep their package rows and stop at 200,000 units, at up to 8 jobs a day.
- So for about 9–12 days the meter runs at about **1.6–1.8 M a day**, over the 1,280,000 watchdog line. These are
  normal writes, which are never stopped, so live feeds keep running.
- Two things suffer:
  - **First loads.** They stop each day once the meter reaches 1,000,000, around midday UTC, and their deferred
    chunks wake after 00:00.
  - **Recovery.** Its room is `1,280,000 - meter at 02:30 - reserve`.
- That is why the order below puts first loads early in the UTC day, and recovery after Ubuntu has caught up.

**Lost rows: the production job list.** Production's update and first-load jobs that can have dropped package rows
are the complete `big-file` and `first-load` jobs of three sources:

- ubuntu: 4 jobs;
- github-advisory-db: 22 jobs;
- cve-list: 45 jobs.

The Ubuntu first-load job is included. Its package rows depend on the affected backfill, which stopped at
`UBUNTU-CVE-2020-13323`, so the recovery dry run also measures what that pass never sent. Read the list with:

```sh
npx wrangler d1 execute ti_control --remote --json -c apps/api/wrangler.jsonc --command \
  "SELECT source_id, id FROM jobs WHERE status='complete' AND kind IN ('big-file','first-load')
     AND source_id IN ('ubuntu','github-advisory-db','cve-list') ORDER BY source_id, created_at"
```

Turn the output into `--jobs ubuntu:<id>,ubuntu:<id>,…,github-advisory-db:<id>,…,cve-list:<id>,…`. ti-api accepts at
most 100 job ids a source.

### Dry runs: none was run on production

The task allowed a production dry run only where it is strictly read-only. None qualified, so none was run.

- **E2B job dry runs** (`affected-backfill --only recover --dry-run`, `fix-commits-backfill --dry-run`,
  `fix-commits-backfill-cve --dry-run`) are not read-only.
  - Each one is `POST /internal/jobs`: it inserts a `jobs` row in `ti_control`, starts an E2B sandbox, and writes
    `jobs/<id>/counts.json` and a manifest to R2.
  - Production's ti-api and E2B template of 30 Nov do not know these job kinds anyway.
- **`fix-commits-derive.mjs`'s dry run is read-only.** Its plan path is `SELECT`s only (`fixRefKeys`,
  `planBackfill`), and the script asks for `--confirm-production` on any production run, not only for `--apply`.
  It cannot run yet: production has no `fix_refs` table until `advisories/0006` is applied.

The estimates above therefore come from staging's measurements and production's row counts. Each manual step in §5
starts with its own dry run, which gives the exact number before anything is written.

### Order: live feeds are never starved

Rules for every manual job:

- **Start it at hh:15 of 04, 07, 10 or 13 UTC.** That is after the 3-hourly cycle's jobs have finished, and it ends
  (the 40-minute run budget) before the next one starts.
- **Avoid 02:30–03:30** (nightly fold, search index, recovery) **and 14:45–15:15** (EPSS, CPE, the watchdog).
- ti-api runs at most 5 jobs at once, 2 of them kept for deep queries. **Run one manual job at a time**, so a
  cycle's Ubuntu or Red Hat job never gets 429 `too_many_jobs`.

| Day                               | What                                                                                                                                                |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| D0                                | Migrations, deploy, E2B template (§5). Start nothing by hand. The automatic first loads and the feed repairs take the day's first-load room.        |
| D1 04:15                          | GHSA 2024+ reload (small; needs first-load room, so morning UTC).                                                                                   |
| D1 07:15                          | `fix-commits-backfill --dry-run`. At 10:15: the fill.                                                                                               |
| D2 04:15                          | `fix-commits-backfill-cve --dry-run`. At 07:15: fill day 1. Then `fix-commits-backfill` fill day 2 at 10:15, if day 1 did not reach `pass: 'done'`. |
| D3–D5 04:15                       | `fix-commits-backfill-cve` fill, once a day, until `done: true`.                                                                                    |
| D5 or D6                          | `fix-commits-derive.mjs` dry run (read-only). `--apply` only if it plans rows.                                                                      |
| D1–D3                             | `fix-reach` runs by itself. Pause it (`UPDATE fix_reach_spend SET paused = 1`) if the GitHub hour is short (see the token note in §3).              |
| When Ubuntu has caught up (≈ D10) | Recovery dry run with the production job list, then the write run. The 02:30 cron carries on while markers exist.                                   |

"Ubuntu has caught up" means both of these hold:

- `SELECT value FROM cursors WHERE source_id='ubuntu'` is within a day of now;
- the last few Ubuntu `big-file` manifests no longer stop short.

## 5. Owner commands, in order

Run everything from a clean checkout of `main` on the owner's machine (`productionGuard` refuses anything else).
Times are UTC. The best start is **about 10:15 on a Tuesday to Thursday**, which leaves time to smoke-test before
the 12:00 cycle and the 14:45 daily jobs.

### Step 0. Preflight (read-only, plus the `.env`)

```sh
cd <the owner's root checkout>
git status --porcelain                      # must print nothing
git fetch origin --tags && git checkout main && git pull --ff-only
pnpm install --frozen-lockfile
npx wrangler whoami                         # the login expires; log in again if needed

# The four missing .env values are in the running versions' plain-text vars (§3):
npx wrangler versions view 9907d6ab-0fac-41a1-8f34-01fd99d297ae --name ti-api --json \
  | node -e 'const b=JSON.parse(require("fs").readFileSync(0)).resources.bindings;for(const x of b)if(["API_BASE","SITE_ORIGIN","CLERK_PUBLISHABLE_KEY"].includes(x.name))console.log(x.name,x.text)'
npx wrangler versions view 6d75d891-fe7e-48ca-844d-07a526ead654 --name ti-notify --json \
  | node -e 'const b=JSON.parse(require("fs").readFileSync(0)).resources.bindings;for(const x of b)if(x.name==="EMAIL_FROM")console.log(x.name,x.text)'
# Add TI_API_URL, TI_APP_URL, TI_CLERK_PUBLISHABLE_KEY and TI_EMAIL_FROM to .env (gitignored). Optionally
# TI_OPS_EMAIL and TI_OPS_EMAIL_FROM. Leave TI_AFFECTED_RECOVER_DAILY_CAP unset.

# Check the config fills for production (this writes only the gitignored apps/*/wrangler.deploy.jsonc):
node scripts/wrangler-config.mjs production api collector loader mcp notify
```

Decide on the GitHub token (§3) now. A separate production token goes on with
`npx wrangler secret put GITHUB_TOKEN --name ti-collector`.

Record the D1 Time Travel bookmarks for a last-resort restore (read-only):

```sh
for db in ti_control ti_vulns ti_advisories; do npx wrangler d1 time-travel info $db --json; done
```

Then confirm what is pending. Expect the 6 / 1 / 4 / 0 / 0 / 0 of §2:

```sh
for db in ti_control ti_vulns ti_advisories ti_signals ti_world ti_users; do
  npx wrangler d1 migrations list $db --remote -c apps/api/wrangler.deploy.jsonc; done
```

### Step 1. Tag `main`

```sh
C=$(git rev-parse origin/main)
git tag -a v2026.12.0 -m "MTI production release, December 2026" "$C"
git push origin v2026.12.0
```

The tag is later re-checked against the commit Witness built and the one deployed. If `main` moves before step 2
finishes, either use a new tag (`v2026.12.1`) on the new head, or wait.

### Step 2. Witness check of that commit

`witness base-deploy` builds `main`'s head and takes no tag or commit (`docs/deploy.md`). So build now, and check
that the commit it built is the tag:

```sh
witness base-deploy --project MTI           # prints the deployment id (MTI-0 on this project; a new attempt each time)
witness wait --deployment MTI-0 --json      # exit 0 = green
witness status --deployment MTI-0 --json    # the stack's threat-index sha must equal $C
```

A green build looks like this in the build log:

- `ti-ci: commit $C`;
- `gate files: same as main`;
- `ti-ci: all 6 steps passed` (node, lint, no-fetch, typecheck, test, test-workers).

If the sha is not `$C`, stop, and tag the commit that was built.

### Step 3. Check out the tag

```sh
git checkout --detach v2026.12.0
test "$(git rev-parse HEAD)" = "$C" && git merge-base --is-ancestor "$C" origin/main && test -z "$(git status --porcelain)"
pnpm install --frozen-lockfile
```

### Step 4. Apply the migrations

`pnpm deploy:production` applies them first anyway. Applying them as their own step lets the owner check them while
the 30 Nov code, which ignores them, is still serving.

```sh
node scripts/wrangler-config.mjs production api
for db in ti_control ti_vulns ti_advisories; do
  CI=1 npx wrangler d1 migrations apply $db --remote -c apps/api/wrangler.deploy.jsonc; done
for db in ti_control ti_vulns ti_advisories ti_signals ti_world ti_users; do
  npx wrangler d1 migrations list $db --remote -c apps/api/wrangler.deploy.jsonc; done   # all: "No migrations to apply"
```

Good looks like:

- `0003`–`0008` on control, `0004` on vulns and `0006`–`0009` on advisories each report ✅;
- `SELECT COUNT(*) FROM budget WHERE bulk_writes IS NULL` = the 26 old rows (27 if 20 Dec has started);
- `SELECT COUNT(*) FROM fix_commits` = 0.

### Step 5. Deploy

```sh
pnpm deploy:production
```

It refuses a dirty tree, a commit that is not on `origin/main`, and unpushed commits. It applies any pending
migration (none now) and deploys in the order loader → notify → api → collector → mcp → web. It ends with `✓ …/v1/health
is healthy` and the site check.

**Then rebuild the production E2B template right away.** The deploy does not build it, and the 30 Nov template still
holds the Ubuntu stack overflow and none of the new job kinds. Build it before the next 3-hour cycle:

```sh
E2B_API_KEY=… node e2b/build-template.mjs threat-index-jobs
```

Record the six new version ids:

```sh
for w in ti-loader ti-notify ti-api ti-collector ti-mcp ti-web; do npx wrangler deployments list --name $w --json | tail -c 400; done
```

### Step 6. Smoke tests

```sh
API=$(grep '^TI_API_URL=' .env | cut -d= -f2-)
curl -s "$API/v1/health"                                         # good: {"ok":true}
curl -s "$API/v1/sources" | node -e 'const s=JSON.parse(require("fs").readFileSync(0)).sources;const c={};for(const x of s)c[x.health]=(c[x.health]||0)+1;console.log(s.length,c)'
curl -s "$API/v1/entries/CVE-2021-44228" | head -c 300; echo
curl -s -w ' %{http_code}\n' "$API/v1/fixes"
```

| Check                        | Good                                                                                                                                                                                                                                                                                                                                   |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/v1/health`                 | 200 `{"ok":true}`                                                                                                                                                                                                                                                                                                                      |
| `/v1/sources`                | 200, **56** sources (55 before; `github-repo-advisories` is new). Every source has a `health`. Straight after the deploy many show `failing` or `behind` (the backlogs of §0). After the first cycle and the template, `failing` should shrink toward staging's mix on 19 Dec: live 38, off 8, not-built 7, stored 2, failing 1 (vcdb) |
| `/v1/entries/CVE-2021-44228` | 200, `"access":"preview"` anonymously, `entry.key` = `CVE-2021-44228`, `cvss` 10. Signed in on the site, the entry page renders, with fix commits once the §4 backfills have run                                                                                                                                                       |
| `/v1/fixes`                  | **401 `{"error":"sign_in_required"}`** anonymously. It was 404 before, so this proves the new ti-api is live. Signed in: 200 and a `FixesResponse` (`asOf`, items), empty until fix_refs fill                                                                                                                                          |
| Site                         | `https://mti.motiontic.com/` serves HTML (the deploy checks this). The homepage count reads "N live public sources", lower than before at first                                                                                                                                                                                        |

After the first 3-hour cycle, check these read-only:

- `SELECT kind, source_id, status, error FROM jobs WHERE created_at >= '<deploy time>'`: Ubuntu `big-file` is
  `complete`, with no "Maximum call stack size exceeded".
- `SELECT * FROM github_budget ORDER BY hour DESC LIMIT 3`: under 4,000 an hour, and `rate_remaining` well above
  1,000.
- `SELECT * FROM github_host_stop`: empty.
- `SELECT day, d1_writes, bulk_writes FROM budget ORDER BY day DESC LIMIT 2`.

### Step 7. The data steps, by the §4 schedule

```sh
API=$(grep '^TI_API_URL=' .env | cut -d= -f2-)
export JOB_HMAC_SECRET=…    # production's, from the owner's secrets file; never in a shell history you keep

# D1 04:15: GHSA 2024+ reload (docs/evidence/ghsa-2024-gap-2026-12-18.md §5)
HEAD=$(gh api repos/github/advisory-database/commits/main -H 'Accept: application/vnd.github.sha')
pnpm --filter @ti/e2b-jobs start-job -- --api "$API" --kind first-load \
  --source github-advisory-db --url "https://github.com/github/advisory-database/archive/$HEAD.tar.gz"
#   good: SELECT substr(published,1,4) y, COUNT(*) FROM advisories WHERE source='github-advisory-db' AND published >= '2024' GROUP BY y
#   about 3,566 / 3,674 / 13,318+ (2026 grows daily)

# D1 07:15, then 10:15: OSV + GHSA fix commits
pnpm --filter @ti/e2b-jobs start-job -- --api "$API" --kind fix-commits-backfill --dry-run
pnpm --filter @ti/e2b-jobs start-job -- --api "$API" --kind fix-commits-backfill
#   good: jobs/<id>/counts.json pass: 'done' (rerun the next day if not)

# D2..D5: kernel CNA + NVD fix commits
pnpm --filter @ti/e2b-jobs start-job -- --api "$API" --kind fix-commits-backfill-cve --dry-run
pnpm --filter @ti/e2b-jobs start-job -- --api "$API" --kind fix-commits-backfill-cve     # once a day until done: true
#   good: SELECT origin, COALESCE(grade,'none'), COUNT(*) FROM fix_commits GROUP BY 1,2
#   staging for scale: cna_git gold ~113.6k, patch_ref silver ~13.4k, advisory silver ~8.2k

# D5/D6: derive check (read-only dry run first)
node scripts/fix-commits-derive.mjs --env production --confirm-production
#   only if it plans rows:  … --confirm-production --apply

# ≈ D10, once Ubuntu has caught up: recovery
JOBS='ubuntu:<id>,…,github-advisory-db:<id>,…,cve-list:<id>,…'     # from the §4 query
pnpm --filter @ti/e2b-jobs start-job -- --api "$API" --kind affected-backfill --only recover --dry-run --jobs "$JOBS"
#   read jobs/<id>/counts.json: missing / stale / units per source; at 600,000 a day, days = units / room
pnpm --filter @ti/e2b-jobs start-job -- --api "$API" --kind affected-backfill --only recover --jobs "$JOBS"
#   the 02:30 cron then continues nightly until every source is current and its markers are gone
```

## 6. Rollback

**Workers.** `wrangler rollback` moves a Worker back to a stored version in seconds and needs no rebuild. Roll back
producers before consumers, the reverse of the deploy. That way the old loader is the last to change, and it is not
handed new-format work for long.

```sh
npx wrangler rollback aa0da44d-cabf-4997-a515-753b00be9bfb --name ti-web       -m "rollback v2026.12.0"
npx wrangler rollback 4547ce7f-3b74-4472-95d7-054373f6d45d --name ti-mcp       -m "rollback v2026.12.0"
npx wrangler rollback cbf088ec-935f-4677-b759-c0fa8a1a12fe --name ti-collector -m "rollback v2026.12.0"
npx wrangler rollback 9907d6ab-0fac-41a1-8f34-01fd99d297ae --name ti-api       -m "rollback v2026.12.0"
npx wrangler rollback 6d75d891-fe7e-48ca-844d-07a526ead654 --name ti-notify    -m "rollback v2026.12.0"
npx wrangler rollback 4b605600-28b3-4043-babf-fa48be6f495e --name ti-loader    -m "rollback v2026.12.0"
```

Earlier versions, in case 30 Nov's is itself bad (`wrangler deployments list`, 28 Nov 22:21–22:22 UTC):

| Worker       | Version                                |
| ------------ | -------------------------------------- |
| ti-loader    | `58f7e6f9-38b3-4b35-8477-6c607a9f6ad9` |
| ti-notify    | `83bde30f-41dd-4efa-8993-cccc9a1e6d0f` |
| ti-api       | `68c66cbc-69e5-4770-a809-a6cf075100af` |
| ti-collector | `34c283da-23a8-424c-85f0-6f018e1817ab` |
| ti-mcp       | `0ce3f5fb-6c74-43a2-84bf-fb065bee51a1` |
| ti-web       | `f815ceac-dd41-4c08-906c-816ec6fb9a14` |

What else happens on a rollback:

- **The cron triggers stay.** Triggers are not part of a version, so the collector keeps `20 * * * *`. That is
  harmless: the 30 Nov planner maps an unknown cron to no sources, and its daily jobs key on their own crons. A
  redeploy of the old commit would remove it, but is not needed.
- **The E2B template.** Rebuild it from the 30 Nov code (`git checkout 4076b3d && E2B_API_KEY=… node
  e2b/build-template.mjs threat-index-jobs`). Note that this brings back the Ubuntu stack overflow.
- **Queued work.** A few `ti-load` chunks in the new format (for example `fix_refs` rows) can reach the old loader
  and dead-letter. That is accepted: the rows come back when the release is redeployed.
- **Migrations stay applied. Do not reverse them.**
  - Every one is additive, and the 30 Nov code never reads the new tables or columns. Its inserts into `budget`
    name their columns, and `bulk_writes` defaults to 0.
  - D1 has no down migrations. Dropping the tables would only lose the backfills' work, and a later redeploy would
    need them again.
  - `d1_migrations` keeps them recorded, so a redeploy applies nothing twice.
- **Last resort only.** If a migration somehow corrupted existing data (no statement here can, see §2), use
  `wrangler d1 time-travel restore <db> --bookmark <step 0 bookmark>`. It is destructive: every write since is lost,
  including the live feeds'.

## 7. Risks, ranked

1. **The deploy fails as things stand: the `.env` lacks four production values** (`TI_API_URL`, `TI_APP_URL`,
   `TI_CLERK_PUBLISHABLE_KEY`, `TI_EMAIL_FROM`). `fillConfig` refuses before anything is written, so this is safe
   but blocking. Step 0 copies them from the running versions.
2. **The GitHub token is probably shared with staging (§3).** After the deploy, two guards each budget 4,000 an
   hour against one 5,000 quota, and both stop at the 20% line. CVE List, OpenSSF, PoC-in-GitHub, Metasploit, GHSA,
   `github-repo-advisories` and `fix-reach` lose cycles in both environments. Give production its own token before
   the deploy.
3. **The E2B template is not rebuilt by the deploy.** Without step 5's rebuild, Ubuntu keeps failing, and the new job
   kinds (fix-commit backfills, recovery, EPSS diff) fail or run old code. Rebuild it right after `deploy:production`,
   before the next 3-hour cycle.
4. **About two weeks of heavy D1 writes from Ubuntu's catch-up (§4).**
   - The meter runs at about 1.6–1.8 M a day, over the watchdog line every day. Nobody is emailed, because
     production has no `OPS_EMAIL`.
   - First loads get only the morning window, and recovery gets little room.
   - Cost: up to about $21 in all.
   - If this is not acceptable, the alternative is a code change, not a config: make Ubuntu's catch-up cheaper,
     for example by raising the package cap now that #101 diffs at the loader. It is not covered here.
5. **The homepage count falls and `/v1/sources` shows `failing` at first.** Honest health (#87) exposes production's
   weeks-old breakage until the first cycles run. Expect questions, and check again after 24 hours.
6. **First loads and backfills land on the same days.** With one manual job at a time in the off-cycle windows,
   nothing should collide. The real limit is ti-api's 3 free job slots: a manual job at the wrong minute makes a
   cycle's Ubuntu or Red Hat job get 429 `too_many_jobs`, and lose that cycle.
7. **fix-reach spends a new 8,000 GitHub requests** on production. The cap was approved for staging. Confirm it, or
   pause it with `UPDATE fix_reach_spend SET paused = 1` (a production write, so the owner's).
8. **Rollback leaves the new schema and the `20 * * * *` cron in place.** Both are harmless to the 30 Nov code (§6).
   A rollback also brings back every broken feed of §0.
9. **Which commit production runs (`4076b3d`) is inferred, not recorded.** If the 30 Nov deploy came from a dirty tree,
   §1's list may be off by local changes. The migrations, the bindings and the version dates all agree with
   `4076b3d`.
10. **The `production` path is the stopgap.** MTI-REL is blocked (`docs/deploy.md`), so this is an owner-run
    `pnpm deploy:production` from the owner's machine, guarded by `productionGuard`. The guard checks the tree and
    `origin/main`, not the Witness result: step 2's sha check is what ties the deploy to a green build.
