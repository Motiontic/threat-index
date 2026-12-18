# SPEC: update jobs stop short at the package cap instead of dropping package rows

Dispatch task_05aba1a8c57d, second PR (after #101). Base `main` `4552d40`. Coordinator's decision: no inline item
limit for Ubuntu; silently dropping package rows over `UPDATE_PACKAGE_WRITE_CAP` is data loss and must go.

## Problem

A change-list update (`big-file`) whose package rows came to more than 200,000 meter units (counted in the sandbox,
before any diff) dropped all of them and logged "package rows left to the backfill". 7 of Ubuntu's 8 update jobs
did (1.4 M–5.9 M units each). Staging now has 53,829 Ubuntu records with stale or missing package rows.

## Behaviour

1. A change-list update counts each document's package units as the sandbox sends them (`packageUnitsOf`: ranges,
   the `package_advisories` row, `fix_refs`). It fetches the window in list order, 200 lines at a time.
2. It takes documents until the next one would pass the cap. It always takes the first, so a run moves on. Lines
   over the size limit are passed over, as before.
3. When it stops short, the manifest cursor is the last line it took. ti-api already accepts such a cursor (inside
   the window) for `big-file`. The next run carries on from there.
4. A change-list update never drops package rows. Logged: `package units` (units, lines, cap, stoppedShort, reached).
5. Unchanged: first loads never write package rows; an archive update (git sources) still leaves them to the
   backfill, since an archive has no line to stop at (follow-up below).

## Out of scope (follow-ups)

- Archive updates: let the sandbox read stored `package_advisories` (and ranges) so unchanged records send nothing and
  the cap counts real changes. Measured loss from archives now: 72 GHSA records, 17 CVE List records.
- Recovery of the 53,829 Ubuntu records (runbook in PROOF), after #101 and this PR are deployed.
