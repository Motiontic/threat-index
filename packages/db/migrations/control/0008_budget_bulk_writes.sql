-- The part of a day's `d1_writes` that came from backfill jobs (packages/core/src/budget.ts BULK_WRITE_JOB_KINDS:
-- the affected-backfill passes, recovery included, and the fix-commit backfills). `d1_writes - bulk_writes` is the
-- day's normal writes (feeds, update jobs, first loads), which ti-api measures to size the reserve the recovery pass
-- leaves for them (normalWriteReserve).
--
-- NULL means the day was not split: every row that exists when this runs, today's included. `NULL + n` stays NULL,
-- so a day that was already running is never read as split with its earlier backfill writes missing. Rows created
-- after this (the first write of each new UTC day) start at 0.
ALTER TABLE budget ADD COLUMN bulk_writes INTEGER DEFAULT 0;
UPDATE budget SET bulk_writes = NULL;
