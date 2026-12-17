# own_record backfill and GitHub guard 403 kinds

Spec written 2026-12-17 against `main` at `f0f1fe5` (PR #90 merged). Branch
`csakash/own-record-backfill-guard-403`. Two follow-ups to #90, one PR.

## 1. Fill `fix_refs.cves` for old rows, so `own_record` can be computed

**Problem.** `fix_commits.own_record` (guard (a) of advisory gold) is 1 when some record of the row's origin names at
most one CVE, read from `fix_refs.cves`. That column came with migration 0007 and is NULL for every row stored
before it. On staging every `osv` (20,888) and `github-advisory-db` (37,973) row is NULL, so all 45,722 advisory
`fix_commits` rows have `own_record = 0` and no advisory row can pass both guards.

**Where the data is.** The CVE count needs the record's aliases.

- The lake (`lake/records/<source>/`) holds parsed `AdvisoryRecord`s, which keep no aliases.
- `raw/` in R2 holds only the collector's incremental runs.
- The history came from OSV's bulk zips (`fix-commits-backfill`), which were downloaded to scratch and never stored.

So the raw is not kept, and the backfill reads OSV's GCS bulk zips again. That is OSV's bucket, never GitHub.

**Change.** `fix-commits-backfill` already parses every OSV and reviewed-GHSA record in those zips with the live
parsers and sends `fixRefWrites` against the stored rows. That comparison covers every column, `cves` included, so a
NULL row differs from the parsed row and is upserted. A row that already matches writes nothing. The loader's derive
then recomputes `own_record` for that vuln.

The only thing missing was a way to walk again after the first walk finished: a done state does nothing. So the job
gets rounds:

- `WALK_ROUND = 2`. The state stores `round`; a state with no `round` is round 1.
- When the stored round is lower, the next run starts the walk again from the top, once, keeping the day's spend.
- A state with a round above the code's fails closed (malformed).
- Same daily cap (300,000 units), same run budget, same resumability (per-ecosystem `after`), same egress check.
- Runbook step 6 in the job's file comment explains it.

**Acceptance.**

- A done round-1 state starts one new walk, which upserts exactly the rows stored with NULL `cves`, each with its
  count, and deletes nothing.
- The next run sends nothing.
- `parseState` reads a state with no round as round 1 and rejects bad rounds.
- A measurement against staging data reports how many advisory rows get `own_record = 1`, and 20 sampled rows are
  checked by hand.

## 2. Only a rate-limit 403 stops a GitHub host

**Problem.** `github-budget.ts` stops the answering host until UTC midnight on any 403. A 403 can be about one repo
(blocked, DMCA, private, SSO), and one such repo then stops `api.github.com` for every source for the day.

**Change.**

- `isRateLimit403(headers, body)` is true when:
  - `X-RateLimit-Remaining` is `0`, or is present but unreadable (fail closed);
  - there is any `Retry-After`; or
  - the body names a rate limit: secondary, "abuse detection", or the primary "API rate limit exceeded".
- `findStops` stops the host until midnight on a 429 or such a 403. It still stops on a secondary-limit body with any
  4xx, and on any `Retry-After`. The low-remaining stop of every host is unchanged.
- `stopsGithubHost(status, headers, body)` is the same rule for `http.ts`. A 429, a rate-limit 403 or a secondary
  limit fails as `github-budget`. Any other 403 goes on as any 4xx: PatternError `http` with status 403, no
  process stop, no shared stop.
- fix-reach: a 403 that arrives as `http` is about the repo. Every commit of that repo is closed (`error`, final),
  its other rows are skipped for the rest of the tick, and the tick goes on. A rate-limit 403 or a 429 still ends
  the tick and leaves the row.
- `docs/fix-commits.md` rule 5 and the reachability section say the same.

**Acceptance.** There are tests for each 403 kind in core (decision and fake D1), patterns (`request()`), the
Workers D1 test, and fix-reach (unit and Workers):

- remaining 0;
- Retry-After;
- secondary-limit body;
- primary-limit body;
- blocked repo;
- DMCA;
- private repo;
- SSO.

429 behaviour is unchanged, and the existing tests for it still pass.
