# SPEC: GitHub fair share per source, and CVE List big commits through the guard

Dispatch task_767512a9c64b. Base `main` `53b9b88`. Numbers: `docs/evidence/github-fair-share-2026-12-18.md`.

## Problem

1. On 18 Dec, OpenSSF's backlog used all 4,000 of the hour-00 GitHub requests (`GITHUB_HOURLY_CAP`) and the run
   failed. Every other GitHub reader, including the 00:20 reachability tick, got no requests that hour.
2. CVE List's E2B `big-file` job failed at 03:00 with "download refused: status 429". That error comes from the
   archive download (codeload), which is anonymous and cannot be budgeted.

## Behaviour

1. **Share.** No reader gets more than `GITHUB_SOURCE_HOURLY_SHARE` (1,000) GitHub requests in one hour.
   - A reader is a registry source id, or `fix-reach`.
   - The hourly cap and the host stops are unchanged.
   - The share and the cap are reserved together and atomically (`github_source_budget`, control migration 0006).
   - **Pools.** Source file reads (contents API or raw, for a source reader) together get at most 3,000 of the hour
     (`github_budget.file_requests`). Every other request gets the other 1,000, and file reads never take it. That
     covers head, compare and commit-list calls, `fix-reach`, and a request with no reader.
     A file read refused for the pool is paced like a share refusal.
   - `fix-reach` starts a tick only while the floor pool has used less than 500.
   - Rows of `github_source_budget` older than 3 days are deleted by the daily watchdog.
2. **Paced, not failed.** A request refused for the share or the cap throws `github-deferred`.
   - The collector ends the run `ok` if it made progress and `skipped` if it did not. The error column says why.
   - The run keeps the last saved cursor.
   - A paced `ok` run does not end a source's first pass, as a step-limit `ok` run does not.
   - A refusal caused by a host stop is still `github-budget` (failed), as before.
   - `fix-reach` treats both refusals the same way: it stops for the hour.
3. **Resume.** The hourly `20 * * * *` cron also plans a paused run, which is any git source where all of these hold:
   - its cursor is mid-range;
   - it has had a success;
   - its latest run is not `running` and not `failed`.
4. **Big commit.** When compare (300 files at most) cannot list one commit:
   - the git pattern pages that commit's files from the commit API (50 a page);
   - it reads each data file through the contents API, at most 40 per step;
   - all requests go through the guard with the token.
   - The cursor `{base, head, done, tip, commit: true}` counts positions in the commit's file list.
   - It falls back to the archive job only when base is not the commit's parent, or the commit has more than 2,950 files (60 pages: the API lists 3,000 at most, so a
     60th page may be cut).

## Out of scope

- First loads (no cursor) are still a codeload archive in E2B.
- A single file over 5 MiB still goes to E2B by itself.
