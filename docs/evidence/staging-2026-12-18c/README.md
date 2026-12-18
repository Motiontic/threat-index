# Staging after #104, #106, #109, #110: deploy of `84f0f6a`, the github-repo-advisories derive, the 19:20 continue (2026-12-18)

Staging was deployed from `main` `84f0f6ad3d39d49bc4417b0e279b741dc4b4c76a`, which brings four PRs live together:
#104 (every `fix_refs` write derives `fix_commits`), #106 (a repository advisory's link is a fix only when its text
says so), #109 (the hourly continue resumes a deferred non-git first pass) and #110 (the planner reads last success
over all time; held and deferred runs leave a deferred row). Production was not touched and no GitHub Actions ran.

Times are UTC on 2026-12-18. Every D1 number comes from a read-only query against the staging databases:

```sh
# from the clean checkout of 84f0f6a, after the deploy wrote apps/api/wrangler.deploy.jsonc
./node_modules/.bin/wrangler d1 execute <db>_staging --remote --json \
  --config apps/api/wrangler.deploy.jsonc --env staging --command "<SQL>"
```

## 1. CI and deploy

- **Witness:** `witness base-deploy --project MTI` started MTI-0 attempt 12 at 18:18. Its build log shows
  `ti-ci: commit 84f0f6ad3d39d49bc4417b0e279b741dc4b4c76a`, `runner from main 84f0f6a…`, `gate files: same as main`
  and `ti-ci: all 6 steps passed` (node, lint, no-fetch, typecheck, test: 2,417 passed and 5 skipped, test-workers:
  1,232 passed). It was ready at 18:23. (`witness status` still shows `lastFeedback` from attempt 1 on 17 Dec, a
  corepack install failure; the deployment and attempt 12 are `ready`.)
- **Deploy:** run from a new clean detached worktree at `84f0f6a`, following `docs/deploy.md` "Staging": `HEAD` = the
  commit, an ancestor of `origin/main`, clean tree; the owner's gitignored `.env` copied in (not committed);
  `pnpm install --frozen-lockfile`; `pnpm deploy:staging` from 18:24:21 to 18:26:28, exit 0 (`deploy.txt`).
- **Migrations:** none pending on any of the six databases.
- **Caps:** taken from the root `.env`, unchanged. `ti-api-staging` has `AFFECTED_RECOVER_DAILY_CAP = 1000000`.
  `TI_FIRST_LOAD_DAILY_CAP_STAGING` is not in `.env`, so the loader keeps the default 1,000,000 (as before).
- **Crons:** `ti-collector-staging` keeps `0 */3 * * *`, `45 14 * * *`, `30 2 * * *` (affected-backfill),
  `0 5 * * 1` and `20 * * * *`.
- **Worker versions:**

  | Worker | Version |
  | --- | --- |
  | ti-loader-staging | `d5629d32-9213-4057-af30-dae08701affc` |
  | ti-notify-staging | `4edea29c-74c7-4859-8238-84d4d7b83578` |
  | ti-api-staging | `c874dd6e-f79b-423c-a81c-6724a29c4534` |
  | ti-collector-staging | `8b4067a5-33eb-42ca-a5d8-e7f5d6cb0ca1` |
  | ti-mcp-staging | `5b571d65-f22e-4515-8ffe-61ab2a7f051c` |
  | ti-web-staging | `981a8141-2c19-42c8-9ab4-87545eb7b06d` |

## 2. Smoke checks

- `GET https://ti-api-staging.intraface.workers.dev/v1/health`: HTTP 200, `{"ok":true}`.
- `GET /v1/sources`: HTTP 200, 56 sources: 38 `live`, 2 `stored`, 8 `off`, 7 `not-built`, 1 `failing`. The failing
  one is `vcdb` (last success 15 Dec, last run `failed`), which #110 targets; its next daily tick is 19 Dec 14:45.
  `github-repo-advisories` is `live`, last success 18 Dec 12:30.

## 3. The github-repo-advisories derive (#104 backfill, held back in #108)

Run from the `84f0f6a` checkout. Dry run (`derive-dry-run.txt`), then `--apply` (`derive-apply.txt`, 18:28:19 to 18:30:44):

```sh
node scripts/fix-commits-derive.mjs --env staging --source github-repo-advisories
node scripts/fix-commits-derive.mjs --env staging --source github-repo-advisories --apply
```

**Dry run, per source** (449 keys read, 449 to derive; 1,080 upserts, 872 new, 0 deletes; gold +0, silver +0,
downgraded 0):

| Source | Keys | Refs derived | Upserts | New rows | Gold+ | Silver+ | Downgraded |
| --- | --- | --- | --- | --- | --- | --- | --- |
| github-advisory-db | 130 | 0 | 206 | 0 | 0 | 0 | 0 |
| github-repo-advisories | 449 | 872 | 1,078 | 872 | 0 | 0 | 0 |
| nvd | 58 | 0 | 79 | 0 | 0 | 0 | 0 |
| osv | 83 | 0 | 120 | 0 | 0 | 0 | 0 |

**Apply:** 449 keys, 1,080 upserts, 0 deletes, 46 rounds. Planned again afterwards: 0 to derive. `fix_refs` of
github-repo-advisories with no `fix_commits` row: 872 → **0**.

**`fix_commits` by grade, rows matching a github-repo-advisories `fix_refs` row** (same as rows whose evidence names
the source, after the apply):

| Grade | Before | After |
| --- | --- | --- |
| high | 60 | 60 |
| medium | 35 | 35 |
| low | 111 | **983** |
| total | 206 | 1,078 |

All of `fix_commits`: high 126,534 → 126,534, medium 33,234 → 33,235, low 16,379 → 17,253 (the +2 low and +1 medium
beyond this source came from ordinary collector writes in between).

- **No grade lowered:** the plan's `downgraded` is 0, `--apply` refuses a plan with a downgrade or a delete, and the
  high and medium counts are unchanged.
- **Every new row is low.** The stored refs predate #106's rules (`pr` 546, `ref_other` 461, `ref_web` 71; no
  `ref_fix`). Under the #106 derive a repository-advisory link is medium only as `ref_fix`, so none is lifted (#106
  evidence §7). When the `RULES_VERSION` 2 re-pass re-parses an advisory, `fixRefWrites` replaces its refs and #104
  derives again, so a link the text names as the fix becomes `ref_fix` (medium) then.
- **Low is not served by default.** `GET /v1/fixes` (signed in) defaults to `minConfidence = medium`
  (`apps/api/src/lib/fixes.ts` `parseFixesParams`, `fixesQuery`), so the 872 new rows are served only with
  `minConfidence=low`; the source's rows it serves by default are still the 95 high and medium. An anonymous
  `GET /v1/entries/CVE-2024-41111` (one of the new rows' keys) returns no fix commits. The signed-in entry and package
  pages (`readFixRows`, `ENTRY_FIX_COMMITS`) list fix commits of every grade, each labelled with its confidence and
  low last; that is how the 16,379 low rows already there were shown, unchanged here.

## 4. The 19:20 continue tick (#109)

**Before the tick** (read at 18:35): the latest github-repo-advisories run was `01MA4GC1…` (12:01:30 to 12:30:27,
`ok`, error `github-deferred: the GitHub hourly cap is reached (4000) … (after 97 steps)`); the cursor was
`{"at":166,"r":{…}}` with no `v` (written 12:29:52); no `jobs` row; `github_source_budget` showed 927 requests for it in
hour 12 and none since. So the #109 planner's conditions held: latest run `ok` with a `github-deferred:` error, a
success (that run) and a cursor, pattern `repo-advisories` (not heavy), and no finished pass (`PASS_DONE_SQL` skips an
`ok` run whose error is `github-deferred`).

**What it did:**

- `runs`: **`01MA59K9MQRBY2GZG8SJHT5HAF`** started **19:21:13**, finished 19:31:49, `ok`, found 1,605, written
  2,532, **no error**: it went from repo 166 to the end of the list (225 repos) inside the hour's share.
- GitHub: `github_source_budget` hour 19 = **272** requests for github-repo-advisories (share 1,000); the hour's
  total 1,266 of 4,000, `rate_remaining` 4,247. `fix-reach` still got its 150.
- Cursor (19:31:49): `{"v":2,"at":0,"r":{}}`. The first pass is finished, so the next pass starts at repo 0 under
  `RULES_VERSION` 2 and re-lists repos 0–165 (#106 §7). That one runs on the daily 14:45 tick: with an `ok` run and
  no error the source now counts as having finished a pass, so the continue tick no longer resumes it.
- The re-parse under #106 and the in-step derive of #104 (`fix_refs` written by the collector now derive
  `fix_commits`):

  | | After §3 (18:30) | After the run (19:32) |
  | --- | --- | --- |
  | `fix_refs` rows (keys) | 1,078 (449) | 1,339 (599) |
  | `pr` / `ref_fix` / `ref_other` / `ref_web` | 546 / 0 / 461 / 71 | 611 / **204** / 440 / 84 |
  | refs with no `fix_commits` row | 0 | **0** |
  | `fix_commits` high / medium / low | 60 / 35 / 983 | 62 / **237** / 1,040 |

  The 204 `ref_fix` links (text names them as the fix) are medium and served by default; every other repository
  advisory link stays low.

## What is left

- The re-pass of repos 0–165 under #106's rules: the daily tick, 19 Dec 14:45 (with vcdb's daily tick, #110).
- The 02:30 affected-backfill cron is unchanged and was not run by hand.
