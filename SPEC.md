# fix-reach: the reachability check for advisory fix commits (guard (b))

Spec written 2026-12-17 against `main` at `50b42a6`. Branch `csakash/advisory-reachability-check-fix`. The owner
approved this check and a budget of about 8,000 GitHub requests on 17 Dec 2026.

## Problem

PR #86 graded fix commits: gold is `cna_git` (kernel) only. Advisory `high` rows are silver until they pass two
fail-closed guards, `own_record` (a) and `reachable` (b), and `ADVISORY_GOLD_CLEARED` is set by a reviewed PR after
a fresh blind sample. `reachable` is NULL (not checked) on every row: nothing in MTI checks it
(`docs/fix-commits.md`). The advisory-gold sample found one row (CVE-2023-48795, `connectbot/sshlib`) whose SHA is
not in its repo at all.

## Changes

1. **The job** (`apps/collector/src/fix-reach.ts`), on a new hourly collector cron `20 * * * *` that plans no
   source. Each tick checks a bounded slice of advisory `silver` commits that are not checked yet (or whose check
   failed more than 7 days ago), `own_record = 1` first, one check per distinct (repo, SHA).
   - **GitHub:** `GET /repos/{o}/{r}/compare/HEAD...{sha}?per_page=1` through the patterns HTTP client and the
     shared GitHub guard. Only `status` is read. `behind`/`identical` → `default_branch` (reachable 1);
     `ahead`/`diverged` → `off_default` (reachable 0: another branch, a tag, a fork or force-pushed away). A 404 is
     asked again against the default branch from `GET /repos/{o}/{r}`: still 404 → `missing` (0), repo 404 →
     `repo_missing` (0).
   - **Other hosts:** git protocol v2 over HTTPS (`info/refs`, then one `git-upload-pack` fetch of the SHA with
     `deepen 1` and `filter tree:0`, read only to the `packfile` line). Sent → `exists` (1); `not our ref` →
     `missing` (0); no v2/shallow/filter → `unsupported` (NULL). Never sent to a GitHub host, no credentials.
   - Timeouts, 5xx and refusing hosts → `error` (NULL), tried again after 7 days.
2. **Limits.** At most 150 GitHub requests per tick, none once the hour has used 3,000 of the guard's 4,000, and
   8,000 in all (`REACH_GITHUB_TOTAL_CAP`, kept in the new `ti_control.fix_reach_spend`, which also has a `paused`
   switch). Other hosts: 60 per tick, 2,000 in all. A guard refusal or a 403/429 ends the GitHub part of the tick and
   leaves the row unchecked.
3. **Resumable and idempotent.** The to-do list is the rows (`reach_checked_at`); results are saved every 10 checks;
   a checked row is never asked about again. A partial index (`fix_commits_reach_todo`) keeps the to-do query cheap.
4. **Columns.** Migration `advisories/0008_fix_reach.sql` adds `reach_status`, `reach_method`, `reach_checked_at`
   and the partial index. Migration `control/0005_fix_reach_spend.sql` adds `fix_reach_spend`.
5. **Loader.** The derive no longer writes `reachable`, so a derive that read the row before the job wrote it cannot
   put NULL back. A new row still starts at NULL.
6. **Never** flips `ADVISORY_GOLD_CLEARED` or any grade. Writes are metered on the daily D1 meter (steady).

## Out of scope

- Serving `reachable` or `reach_status` in the API.
- Telling a release-branch backport from a force-pushed commit on GitHub (would need a request per branch or tag).
- Guard (a): `own_record` is 0 on every advisory silver row on staging today (records stored before migration 0007
  have `fix_refs.cves` NULL until they are parsed again), so no row can pass both guards until that is fixed.

## Acceptance

- Tests: commit on the default branch, missing (404), force-pushed away (`diverged`), missing repo, `HEAD` not
  accepted, a non-GitHub v2 host (present and missing), a non-v2 host, a refusing host, a redirect to GitHub refused,
  the guard refusing mid-run and the next tick resuming with nothing checked twice, a 403 stop, the caps, pause,
  retry after 7 days, and (Workers) the D1 store, the shared guard tables and the loader keeping `reachable`.
- `pnpm build` clean; Witness green.
