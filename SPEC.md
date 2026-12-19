# SPEC: the recovery pass leaves a measured reserve for the day's normal writes

## Problem

On 19 Dec 2026 staging's D1 write meter passed the watchdog line (1,280,000, 80% of 1,600,000) at about 03:30 UTC
(1,283,300 at 03:34). The 02:30 recovery pass (`affected-backfill { only: 'recover' }`, job
`01MA5SJA00545NQWC0JV4AE61C`) saw a meter of 226,971 and sent 852,862 units: all of
`1,280,000 - 200,000 - 226,971`. The flat 200,000 reserve was less than the rest of the day's normal writes: during
Ubuntu's 18 Dec 14:04 republish each 3-hourly Ubuntu update job writes about 200,000 units, and the 03:01 one took
the day over the line. The owner's rule: recovery runs at up to 1,000,000 a day, never at the expense of live feeds,
and never by editing the meter.

## Behaviour

1. The meter keeps one more figure per UTC day: `budget.bulk_writes` (control migration 0008), the part of
   `d1_writes` written by backfill jobs (`BULK_WRITE_JOB_KINDS`: `affected-backfill`, its recovery pass included,
   `fix-commits-backfill`, `fix-commits-backfill-cve`), together with the `fix_commits` their chunks derive.
   `d1_writes - bulk_writes` is the day's normal writes: feeds, update jobs, first loads.
   - ti-api marks a load message `bulk: true` from the job row's kind, never from the manifest. The loader rejects
     `bulk` on anything but a steady chunk.
   - Days that existed when 0008 is applied, today included, get `bulk_writes = NULL` (not split) and stay NULL;
     each new day starts at 0.
2. When ti-api starts a recovery pass it stamps, next to the cap and `meterAtStart`, `steadyReserve`, built only
   from split days (a row before today with `bulk_writes` not NULL, looked for over the last 30 days):
   - fewer than 3 split days: 200,000 (the floor);
   - otherwise the 95th percentile (nearest rank) of `d1_writes - bulk_writes` over the latest 7 split days, clamped
     to 200,000–500,000, so one odd day cannot stop recovery (owner: about 1,000,000 a day).
   A day from before 0008 measures the backfill itself, not the feeds, so it is never used. ti-api logs
   `recover_reserve` with each day's figure.
3. The pass sends at most `min(cap - other passes today, 1,280,000 - meterAtStart - steadyReserve)`, clamping the
   reserve to 200,000–500,000 itself too, and writes `steadyReserve` into `counts.json`. A request without one uses
   200,000.
4. Normal writes are never stopped or delayed by any of this. The meter is only ever added to.

## Acceptance

- No split days (19 Dec's staging rows, all from before 0008): the 200,000 floor; at day 1's meter of 226,971 the pass
  may send 853,029, not 0.
- 3 split days: their p95. A huge outlier day (3,370,689): clamped to 500,000, room 553,029 at 226,971.
- A quiet week (largest normal day under 200,000) keeps the floor; only the latest 7 split days count.
- A backfill chunk adds to `bulk_writes`; a feed, update or first-load chunk does not; a NULL day stays NULL.
- The reserve tests fail on `main` (`657f469`).

## Out of scope

- The first-load gate (`FIRST_LOAD_DAILY_CAP`, 1,000,000 on staging) is unchanged. It is the one meter check that
  holds writes back: first-load chunks wait for the next UTC day once the meter passes it.
- The Ubuntu update jobs' 200,000-unit stop (`UPDATE_PACKAGE_WRITE_CAP`) and #101's loader filter are unchanged; see
  PROOF §3.
