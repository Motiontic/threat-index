# SPEC: update jobs stop short at the package cap; dropped package rows are tracked and recovered

Dispatch task_05aba1a8c57d, second PR (after #101). Base `main` `4552d40`. Coordinator's decision: no inline item
limit for Ubuntu; silently dropping package rows over `UPDATE_PACKAGE_WRITE_CAP` is data loss and must go.

## Problem

A change-list update (`big-file`) whose package rows came to more than 200,000 meter units (counted in the sandbox,
before any diff) dropped all of them and logged "package rows left to the backfill". 7 of Ubuntu's 8 update jobs
did (205 k–5.9 M units each). Staging now has 53,829 Ubuntu records with stale or missing package rows.

## Behaviour

1. A change-list update counts each document's package units as the sandbox sends them (`packageUnitsOf`: ranges,
   the `package_advisories` row, `fix_refs`). It fetches the window in list order, 200 lines at a time.
2. It takes documents until the next one would pass the cap. It always takes the first, so a run moves on. Lines
   over the size limit are passed over, as before.
3. When it stops short, the manifest cursor is the last line it took. ti-api already accepts such a cursor (inside
   the window) for `big-file`. The next run carries on from there.
4. A change-list update never drops package rows. Logged: `package units` (units, lines, cap, stoppedShort, reached).
5. Unchanged: first loads never write package rows; an archive update (git sources) still leaves them out, since an
   archive has no line to stop at. Both are now tracked (6) and recovered (7).
6. **Tracked.** A load job that leaves package rows out writes `jobs/<id>/package-drop.json`. On complete, ti-api
   writes the pending marker `lake/state/affected-backfill/pending/<source>/<job>.json` (key and contents from the job
   row, never from the sandbox) before it queues anything; a failed write fails the call and the job retries it.
7. **Recovered.** `affected-backfill` gets a recovery pass, `{ only: 'recover', jobs?, dryRun? }`:
   - its input is the pending jobs (markers, plus `jobs: { <source>: [<job id>] }` for drops from before markers);
   - it reads the records those jobs wrote to the lake (newest copy per record among them, from the start: no
     cursor) and the source's stored `package_advisories` (new read-only `rows` access for `affected-backfill`,
     always filtered to one source);
   - each record is `missing` (packages, no stored row), `stale` (stored row older, or the malicious flag differs) or
     `current`;
   - a missing or stale record goes out whole through `packageWrites` with its stored ranges: every range, a delete
     for each stored range it no longer has (all of them when withdrawn), then its `package_advisories` row; one
     record never spans two chunks;
   - it keeps no cursor, so a rerun recomputes from D1 and sends nothing twice. Markers go only when a run finds
     nothing missing or stale for the source;
   - its cap is the environment's `AFFECTED_RECOVER_DAILY_CAP` (ti-api var, stamped into the request; unset is
     600,000; at most 1,280,000, the watchdog line). Owner decision: about 1,000,000 a day;
   - all three passes (main, malicious, recover) count each other's writes today against their own cap;
   - it sends at most `1,280,000 - 200,000 - meter at start`, so it cannot carry the day past the watchdog line;
   - a source with work for 30 write runs in a row logs `recovery not converging`;
   - `dryRun` writes only `jobs/<id>/counts.json` and `jobs/<id>/recover-ids.tsv` (`id, job, missing|stale`).
8. **Picked up.** The collector's 02:30 cron starts the recovery pass (`requestId` per day) whenever a marker exists.

## Out of scope (follow-ups)

- Archive updates reading stored rows in the sandbox, so unchanged records send nothing and are not marked.
- Running the recovery: it needs #101 and this PR deployed, and `TI_AFFECTED_RECOVER_DAILY_CAP[_STAGING]` set
  (Ubuntu's 53,829 records come to about 14 M units: about 14 days at 1,000,000 a day, 24 at 600,000).
