# epss-vulnrichment: load EPSS and CISA Vulnrichment for real

Spec written 2026-12-17 against `main` at `1caa4a7`. Loop: `epss-vulnrichment`, branch `feat/epss-vulnrichment`.

## Context

On mti.motiontic.com/sources, EPSS (daily) and CISA Vulnrichment both show "Never · skipped". They are MTI's two
main "how likely is this to be exploited" inputs: EPSS's probability and percentile, and CISA's SSVC decision
(Exploitation, Automatable, Technical Impact) plus CISA-ADP CVSS and CWE. With no EPSS score on any row, the
package-check priority (`rankPriority`) never sees EPSS, and the entry page and `mti_get_entry` never show it.

## Current state (verified 2026-12-17 on staging D1, read-only queries)

| Place | What happens today |
|---|---|
| `packages/sources/src/sources/epss.ts` | No `pull`. The planner queues a step on the daily cron; the `since` pattern throws not-configured, and the run is stored as `skipped` ("source has no pull config yet"). Last staging run: 2026-12-16 14:46Z, `skipped`. |
| `apps/collector/src/daily-jobs.ts` | A separate daily cron (`45 14 * * *`) starts the `epss-diff` E2B job. Staging: 23 `complete` jobs, 0 failed. |
| `e2b/jobs/src/jobs/epss-diff.ts` | Downloads FIRST's daily file and writes it to the R2 lake (`lake/epss/epss/...`). It sends only `epss_band` change rows for hot CVEs (27,805 on staging). It never sends a per-CVE score. |
| `vulns.epss`, `epss_pct`, `epss_date`, `epss_model` | Always NULL: 0 of 465,714 staging rows have a score. They cannot be filled from a job either: `vulns` writes go through the `newer` rule on `modified`, so an EPSS-only upsert would be dropped (or would have to fake `modified`). |
| `apps/api/src/routes/sources.ts` | "Last success" counts only `runs` with `ok`/`unchanged`. A completed E2B job (`jobs.status = 'complete'`) never counts, so EPSS (job only) and every heavy source show "Never". |
| `packages/sources/src/sources/cisa-vulnrichment.ts` | No `pull` on purpose: CISA-ADP containers are read inside cvelistV5 by `cve-json5`. Its own runs are always `skipped` ("read from CVE List records"). |
| `packages/parsers/src/cve-json5.ts:418-454` | From CISA-ADP it keeps only SSVC Exploitation (`active` → `exploited_wild`, `poc` → `poc` signal) and the ADP CVSS/CWE merged into `vulns`. Automatable, Technical Impact, `none` decisions, the SSVC version and timestamp, and `dateUpdated` are dropped. Staging: 1,829 `exploited_wild` + 41,658 `poc` signals, 37,054 vulns scored by CISA-ADP. |
| `cve-list` on staging | Failing since 2026-12-16 with `github-budget: GitHub answered 429` (another lane's area). Last `ok` run 2026-12-15 12:00Z. |
| `packages/core/src/packages.ts:211` | `rankPriority`: `fix_soon` when EPSS >= 0.1. EPSS is always null, so that branch never fires. |

Upstream totals measured 2026-12-17:

- EPSS `epss_scores-2026-12-16.csv.gz`: 428,382 CVE lines (model `v2026.06.15`, score_date `2026-12-16T12:02:10Z`).
- `cisagov/vulnrichment` at `f4e86d1` (2026-12-17T07:17Z): 240,165 files `YYYY/Nxxx/CVE-*.json`.

## Proposed change

### A. EPSS storage (`ti_vulns`, new migration `0004_epss_vulnrichment.sql`)

```sql
CREATE TABLE epss (            -- one row per CVE in FIRST's file: the current score
  key TEXT PRIMARY KEY,        -- CVE ID
  epss REAL NOT NULL, pct REAL NOT NULL,
  model TEXT NOT NULL,
  modified TEXT NOT NULL,      -- FIRST score_date (ISO) of the file the stored value came from; newer wins
  fetched_at TEXT NOT NULL, job_id TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE epss_history (    -- replaced values: written when a stored value is replaced, under the day it was scored
  key TEXT NOT NULL, day TEXT NOT NULL,
  epss REAL NOT NULL, pct REAL NOT NULL, model TEXT NOT NULL,
  PRIMARY KEY (key, day)
) WITHOUT ROWID;
CREATE TABLE epss_days (       -- one row per loaded file: freshness and completeness
  day TEXT PRIMARY KEY, model TEXT NOT NULL, score_date TEXT NOT NULL,
  upstream_rows INTEGER NOT NULL, bad_rows INTEGER NOT NULL, written INTEGER NOT NULL,
  fetched_at TEXT NOT NULL, job_id TEXT NOT NULL
) WITHOUT ROWID;
```

**The write rule (cheapest history that is still useful).** A CVE's `epss` row is rewritten only when, compared
with the **stored** row, the score changes at the precision MTI shows it (whole
percent at or above 10%, tenth of a percent below), or the percentile moves by at least 0.01, or the model
changes, or the CVE is new. Comparing with the stored row, not yesterday's file, means slow drift is never
lost: the stored value is always within display precision of FIRST's latest file. The value it replaces goes to
`epss_history` under the day that value was scored, so `epss_history` plus `epss` is the full series of shown
values and the first fill writes no history at all. `epss_days` records the day every CVE was last checked, so the
page says "as of <day>" even for rows whose value has not moved. A CVE missing from today's file loses its current
row (its history stays), unless more than 1% are missing, which looks like a cut-short file.

Measured with the job's own code over FIRST's files for 2026-12-02 … 2026-12-16 (`scripts/measure-epss-cost.test.ts`):
a steady day replaces 1,707 to 4,070 values (about 2× that in rows with the new current rows and new CVEs, so
about 4,000 to 9,000 rows, under 0.6% of the 1,600,000 daily D1 budget). Upstream re-scores some days: 2026-12-11
and 2026-12-15 replaced 14,282 and 13,086, and 2026-11-25 and 2026-12-01 replaced 285,484 and 287,894 (about
575,000 rows each, 36% of one day's budget, twice in the month measured). Writing every CVE daily would cost
428,382 rows every day (27%), and a daily snapshot history the same again. Full-precision daily history stays in
the R2 lake (already written) and is reachable through the `epss-history` deep query.

**Backfill.** On its first run (the `epss` table is empty) the job also reads FIRST's dated files for the 14
days before today and applies them in order, so history starts 14 days back. Measured cost for a first run on
2026-12-16: 428,382 `epss` + 58,393 `epss_history` + 1 `epss_days` = 486,776 rows (30% of one day's budget), once,
on the steady meter (counted, not blocked). A 30-day window was measured too: 1,110,903 rows (69%), because two
upstream re-scoring days fell inside it, so 14 days was chosen.

### B. EPSS job (`e2b/jobs/src/jobs/epss-diff.ts`)

- Pages stored `epss` rows (`ROW_TABLES` gains `epss`, read-only) and compares as in A.
- Sends `epss`, `epss_history` and one `epss_days` row through the inbox (`INBOX_TABLES` gains the three).
- Keeps the lake part and the `epss_band` changes exactly as today.
- Fails the job (no rows sent) when more than 1% of lines are bad, as today, or when it would send more than
  2,000,000 rows.

### C. EPSS source status

- `SourceConfig.loadedBy?: 'job'`: the source is loaded by a daily E2B job, not by a step. The planner never
  queues a step for it, so no more `skipped` runs. `epss` sets it.
- `/v1/sources` and `/ops`: "last success" is the later of the newest `ok`/`unchanged` run and the newest
  `complete` job for the source (`jobs.source_id`). The last-run status is the newer of the two
  (`complete` → `ok`). This also stops heavy sources whose job completed from showing "Never".

### D. CISA Vulnrichment (own pull, new table)

- `cisa-vulnrichment` gets `pull.git`: `cisagov/vulnrichment` (branch `develop`), include `*/*/CVE-*.json`, caps
  400,000 files and 5 GiB, and a new parser `vulnrichment`. Pattern `git`, cadence stays `with-cve-list` (the 3-hourly tick, the
  same as CVE List). The first load is an E2B `first-load` job; later runs read the commit diff.
- The parser emits, from the `CISA-ADP` container only: the same signal and CVSS/CWE records `cve-json5` emits
  today (shared code, so both paths write identical rows and the keys deduplicate), plus one new
  `VulnrichmentRecord` per CVE.
- New table in `ti_vulns`:

```sql
CREATE TABLE vulnrichment (
  key TEXT PRIMARY KEY,
  exploitation TEXT, automatable TEXT, technical_impact TEXT,   -- SSVC decision points, lower case
  ssvc_version TEXT, ssvc_at TEXT,
  kev_added TEXT,                                               -- ADP "kev" metric dateAdded
  cvss REAL, cvss_version TEXT, cvss_vector TEXT, cwe TEXT NOT NULL DEFAULT '[]',
  modified TEXT NOT NULL,                                       -- CISA-ADP providerMetadata.dateUpdated
  fetched_at TEXT NOT NULL
) WITHOUT ROWID;
```

  The linker writes `vulnrichment` rows for every record, hot or cold (newer `modified` wins). `cve-json5`
  emits the same record, so the CVE List path keeps the table current between Vulnrichment pulls.
- The `cve-list` special case in the collector's skipped reason goes; the source file comment is rewritten.

### E. Priority, API, MCP, web

- Package-check priority (`rankPriority`, unchanged rules): the `vulnrichment` row's SSVC Exploitation counts as
  `exploited_wild` (`active` → `fix_now`) or `poc` (`poc` → `fix_soon`) for every CVE, hot or cold, while the
  source is shown; EPSS comes from the `epss` table (`packages-lookup` reads both by key), with `vulns.epss` as a
  legacy fallback (always NULL in loaded data).
- `EntryPreview.epss` keeps its meaning (from the `epss` table). New optional fields on `EntryFull`:
  `epssDetail { score, percentile, model, scoreDate, asOf, history[] }` (change points in the last 90 days,
  plus the one before) and `ssvc { exploitation, automatable, technicalImpact, version, decidedAt, kevAdded,
  cvss, cvssVersion, cwe[], updated }`. Each appears only when its source's display mode is `full`; credits
  include the source when shown.
- `mti_get_entry`: `epss` stays a number; new `epss_detail` and `ssvc` objects, built from the API fields only.
- Entry page: EPSS line shows score, percentile, "as of", and the change since the oldest point in the window;
  a "CISA SSVC" block shows the three decision points with the ADP update date.

### F. Licences

EPSS stays `ask`, on and credited. `DATA_LICENSES.md` notes FIRST's published usage terms if found. Vulnrichment
is CC0 (repo LICENSE); its credit text stays.

## Acceptance criteria

1. Unit tests: write rule (display precision, percentile, model, new CVE), backfill ordering, Vulnrichment parser
   on real files (with SSVC + KEV, with CVSS + CWE, with no CISA-ADP), linker emits `vulnrichment` rows for cold
   CVEs, sources/ops last-success with jobs, planner skips `loadedBy: 'job'`, rankPriority with SSVC.
2. `pnpm build` clean. Workers tests run in a sandbox or CI.
3. Staging preview: `/v1/sources` shows EPSS and CISA Vulnrichment with a last success (once the job and pull
   have run after deploy), entry for a known CVE shows EPSS detail and SSVC.
4. Measurements in PROOF: EPSS rows loaded vs the day's line count, Vulnrichment rows vs file count, freshness
   lag, and a 50-CVE random sample checked against FIRST's API and the upstream JSON, mismatches counted.

## Out of scope

- Fixing `cve-list`'s GitHub 429s (another lane). Vulnrichment's own pull shares the same GitHub guard.
- Dropping the unused `vulns.epss*` columns (an applied migration; left NULL and documented).
- Pruning `epss_history` (measured: about 650,000 rows in the month to 2026-12-16, mostly two re-scoring days).

## Rollback

Revert the PR. The new tables are additive; leaving them in place harms nothing. Set KV `ingest: false` for
`epss` or `cisa-vulnrichment` to stop either source without a deploy.
