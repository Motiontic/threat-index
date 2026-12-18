# PROOF: a fair share of the GitHub hour per source, and CVE List big commits through the guard

Fixes the two problems left open in the 18 Dec staging evidence (PR #94, §7 and open item 4). Spec: `SPEC.md`.
Measurements: `docs/evidence/github-fair-share-2026-12-18.md`. Branch `fix/github-fair-share`, base `main` `53b9b88`.

1. **Fair share.** Each GitHub reader (a source, or `fix-reach`) gets at most **1,000** of the 4,000 requests in an
   hour. When a reader reaches that share, or the hour reaches the cap, it is paced (`github-deferred`), not failed.
   - A paced run ends `ok` (or `skipped` if it made no progress), and it keeps its cursor.
   - The hourly `20 * * * *` tick continues paused git runs from that cursor.
   - The hour is split in two pools, reserved atomically with the cap and the share. Source file reads (contents
     API or raw) together get at most **3,000**. Everything else gets the other **1,000**, which file reads can never
     take. That covers head SHA, compare and commit-list calls, `fix-reach`, and requests with no reader. So three
     busy sources fill the file pool and a fourth waits, but no source's head or compare call is starved, and
     neither is `fix-reach`.
   - `fix-reach` starts a tick only while the floor pool has used less than half (500). It sends at most 150 a tick.
   - A paced `ok` run does not end a source's first pass, the same as a step-limit `ok` run.
   - `github_source_budget` rows older than 3 days are deleted by the daily watchdog, and the deletes are metered.
   - On 18 Dec, OpenSSF would have stopped at 1,000 in hour 00, leaving 3,000 for the other readers. It would have
     gone on at 01:20 instead of failing at 00:29 and waiting until 03:00.
2. **CVE List big commits.** The 03:00 429 came from the codeload archive (E2B `download()`: "download refused"), not
   from raw.
   - codeload answers 200 with no token, with a bad one and with a good one, and sends no rate-limit headers. The API
     tarball endpoint 302s to the same anonymous codeload URL. Neither path can be budgeted.
   - A commit that compare cannot list is now paged from the commit API, and its files are read through the contents
     API, in the Worker, through the guard.
   - A 900-file commit (the largest seen in cvelistV5's last 170 commits) costs about 920 budgeted requests, instead
     of an anonymous 230.6 MB archive. The archive remains only for merges and commits of more than 2,950 files (the commit API lists 3,000 at most).

Nothing was deployed, and nothing was run against staging or production. No local server or database was run.

**Deploy note:** control migration `0006_github_source_share.sql` adds `github_source_budget` and the column
`github_budget.file_requests`. `pnpm deploy:staging`
applies pending D1 migrations (`docs/deploy.md`). Without the table, every GitHub reservation fails closed
("github-budget: could not reserve a GitHub request") and no GitHub request is sent.

**Sensitive paths (flag for a human reviewer):**

- `packages/core/src/github-budget.ts`: the reservation SQL. It adds the per-reader share to the hourly-cap
  `UPDATE`, in the same batch.
- `packages/patterns/src/http.ts`: guard refusals now name their cause. Only a stop stays `github-budget`.
- `apps/collector/src/step.ts` and `apps/collector/src/planner.ts`: a run outcome (`ok`/`skipped` for a paced run)
  and a new hourly continue rule.
- `packages/patterns/src/git.ts`: which host the CVE List big-commit reads go to (api.github.com with the token,
  instead of an E2B archive).
- `packages/db/migrations/control/0006_github_source_share.sql`: new migration (a new table, and a column on
  `github_budget`).
- `apps/collector/src/fix-reach.ts`: its start check now reads the floor pool, not the hour's total.
- `apps/collector/src/watchdog.ts`: the daily prune of `github_source_budget`.

## Testing

Laptop: `bash scripts/ci/run.sh node lint no-fetch typecheck test` passes all steps. That is Biome, check-no-fetch,
`tsc`, and 2,237 unit tests (3 skipped).

Workers tests are not run on a laptop (CLAUDE.md). They run in Witness (`make ci`).

New and changed tests:

- `packages/core/src/github-budget.test.ts`:
  - OpenSSF is held at 1,000 in an hour, while CVE List, `fix-reach` and a request with no reader still reserve.
  - The next hour resets the share.
  - The refusal reason is `source-share`, then `hour-cap`, then `stopped` after a 429.
- `packages/db/test/github-budget.workers.test.ts` (real D1): 1,040 reservations for one reader run in parallel.
  Exactly 1,000 are granted, the reader's row reads 1,000, other readers still reserve, and a 429 gives `stopped`.
- `packages/patterns/test/github-guard.test.ts`:
  - A share or cap refusal is `github-deferred`. A stop, or a guard without `refusal`, is `github-budget`.
  - Neither is retryable, and no request is sent.
- `apps/collector/test/step.workers.test.ts`: a deferred step ends the run `ok` after progress, with the reason in
  `error`, and keeps the cursor. A deferred step with no progress ends the run `skipped`.
- `apps/collector/test/planner.workers.test.ts`: the continue tick plans OpenSSF only when all of these hold:
  - its cursor is mid-range and it has had a success;
  - it is not running and has not failed.
  - Settled cursors and non-git sources are never planned there.
- `packages/patterns/test/git.test.ts` (new tests for the big-commit path):
  - A 120-file commit is paged 50 at a time and read 40 data files a step, mid-page resumes included. The output
    matches every data file of the commit exactly once, in order, and the commit then continues toward the branch
    head.
  - Every request goes to api.github.com with the token.
  - A big commit at the branch head settles at the head.
  - A merge (base is not the parent) and a commit of more than 2,950 files (a 60th page) still fall back to the archive.
  - An oversize file is handed off alone, and the cursor moves past it.
- `packages/core/src/github-budget.test.ts`, the pools:
  - three busy sources fill the 3,000 file pool;
  - a fourth source's file read is refused as `file-pool`, but its head call is granted;
  - `fix-reach` still reserves its whole tick of 150;
  - the floor fills only with floor requests;
  - the prune deletes shares older than 3 days and meters the deletes.
- `packages/db/test/github-budget.workers.test.ts` (real D1), the pools:
  - with the hour seeded at 2,900 file reads, 400 parallel file reads by three sources: exactly 100 are granted,
    so the pool stops at 3,000;
  - 150 floor requests by `fix-reach` and a fourth source are all granted;
  - a prune test.
- The same SQL was also run on the real control migrations with `node:sqlite` (a local scratch script, not
  committed). Three sources got 1,000 each, the fourth source's file read was refused and its head call granted,
  and `fix-reach` got 150 of 150. The floor then filled to 849 more, ending at 4,000 requests and 3,000 file
  requests.
- `apps/collector/test/watchdog.workers.test.ts`: the daily watchdog deletes a share row a month old and keeps
  one an hour old.
- `apps/collector/test/quiet.workers.test.ts`: after only a paced (`github-deferred`) `ok` run, the source is still
  on its first pass.
- `test/db-tables.test.ts` and `packages/db/src/tables.test.ts`: the new table is counted and marked never written by
  ingest.

**After deploy, check on staging:**

- `SELECT hour, source_id, requests FROM github_source_budget ORDER BY hour DESC` has no row above 1,000.
- `github_budget` stays at or under 4,000 an hour.
- OpenSSF runs on the `:20` ticks while its cursor is mid-range.
- The next CVE List cycle with a 300-file commit shows `ok` steps and no `big-file` job.

## Risk

- **Migration not applied:** every reservation fails, and GitHub sources fail as stopped. The deploy applies 0006 before
  the Workers (`docs/deploy.md`).
- **A slower backlog.** A first catch-up now takes at most 1,000 requests an hour per source, so a large backlog takes
  hours instead of one burst. That is the intent. The hourly continue tick keeps it moving.
- **The deploy hour.** Requests already counted in the hour of the deploy all land in the floor pool, because
  `file_requests` starts at 0. If more than 1,000 were sent before the deploy, head, compare and `fix-reach` wait
  until the next hour. File reads are not affected.
- **More runs.** The `:20` tick plans a paused git source each hour until its cursor settles. A run whose share is
  used up ends `skipped` after one refused reservation and sends no GitHub request.
- **Big commits cost budget that the archive did not.** That is about one request per file. The largest commit seen
  is under one hour's share, and a bigger one is paced over several hours. Commits of more than 2,950 files still use
  the archive.

## How to revert

Revert the PR's commit.

- The `github_source_budget` table and the `github_budget.file_requests` column can stay: nothing else reads them,
  and they hold only hourly counters.
- Do not edit or delete migration 0006. If the table must go, drop it in a new migration.
- A CVE List cursor saved mid-commit (`"commit": true`) is read as an ordinary mid cursor by the old code. It
  compares `base...head` again, which narrows back to the same commit and hands it to the archive.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
