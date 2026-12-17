# PROOF: own_record backfill (fix_refs.cves) and GitHub guard 403 kinds

These are the two follow-ups to #90. Spec: `SPEC.md`. Branch `csakash/own-record-backfill-guard-403`, base `main`
`f0f1fe5`.

1. **`fix-commits-backfill` round 2** walks OSV's bulk zips once more.
   - It upserts every `fix_refs` row stored before migration 0007 (where `cves` is NULL) with its CVE count.
   - The loader's derive then recomputes `fix_commits.own_record` (guard (a)).
2. **Only a rate-limit 403 stops a GitHub host:** `X-RateLimit-Remaining: 0`, a `Retry-After`, or a body naming a
   rate limit.
   - A 403 about one repo (blocked, DMCA, private, SSO) fails that request alone.
   - The behaviour for 429 and rate-limit 403s is unchanged.

Nothing here changes a grade or `ADVISORY_GOLD_CLEARED`, which is still `false`.

**Sensitive paths (flag for a human reviewer):**

- `packages/core/src/github-budget.ts`: the GitHub guard's stop rule.
- `packages/patterns/src/http.ts`: which GitHub answers fail as `github-budget`.
- `apps/collector/src/fix-reach.ts`: how the reachability job handles a 403.
- `e2b/jobs/src/jobs/fix-commits-backfill.ts`: a sandbox job that writes to D1 through the inbox.

There are no migrations and no `wrangler.jsonc` changes.

## Part 1: where the CVE count comes from, and what it gives

**Why the job reads the bulk zips again.** The task asked to re-parse the stored records if the raw is kept. It is
not kept:

- The lake holds parsed `AdvisoryRecord`s, which have no aliases. The CVE count is
  `new Set([id, ...aliases, ...upstream].filter(isCve)).size`, so it needs them.
- R2 `raw/` holds only the collector's incremental runs.
- The bulk history came from OSV's GCS zips, which `fix-commits-backfill` downloads to scratch and never stores.

So round 2 reads those zips again, as round 1 did. The host is `osv-vulnerabilities.storage.googleapis.com`, which
is not GitHub. The sandbox still refuses to start if github.com answers.

**Measurement.** This was a dry run of the real code path on today's data, not a staging write.

1. Downloaded the 19 `LANGUAGE_ECOSYSTEMS` zips.
2. Ran a throwaway vitest file, not committed, with the job's own `routeOf`, `fixParsers`, `parser.parse` and
   `fixRefRows`.
3. Exported the staging `fix_refs` (118,858 rows) and the advisory `fix_commits` read-only
   (`wrangler d1 execute ti_advisories_staging --remote`).
4. Filled the NULL `cves`.
5. Ran the real `deriveFixCommits` for every vuln.

| Measure                                                     | Value                                                    |
| ----------------------------------------------------------- | -------------------------------------------------------- |
| `fix_refs` rows with `cves` NULL (osv + github-advisory-db) | 58,861                                                   |
| filled by round 2                                           | 58,565                                                   |
| left NULL                                                   | 296: GHSA records no longer in the zips, or no fixes now |
| advisory `fix_commits` rows today, `own_record = 1`         | 0 of 45,722                                              |
| advisory rows after the derive, `own_record = 1`            | **46,109 of 46,409** (99.4%)                             |
| … of them `silver`                                          | **8,030 of 8,094**                                       |
| … of them ungraded (medium, low, PR)                        | 38,079 of 38,315                                         |

Notes on the numbers:

- The derive gives 46,409 advisory rows, against 45,722 stored. The difference is upstream changes since the last
  load; round 2 brings those in too.
- Guard (a) is meant to fail only for records that list several CVEs, and 300 rows fail it. Guard (b),
  `reachable`, and the blind sample do the rest.

**Cost of the run.**

- 58,565 `fix_refs` upserts, at 5 estimated units each, is about 293,000 units.
- That is one day's `DAILY_WRITE_CAP` (300,000), so it takes one or two daily starts.
- The loader rewrites about 46,000 `fix_commits` rows. The estimate covers these, and the loader meters what it
  really writes.

**Hand sample.** 20 of the 46,109 rows that get `own_record = 1`, drawn with mulberry32, seed `20261217`. For each
row I read the record's id, aliases, summary and details.

The question was whether the CVE the row is keyed to is that advisory's own record. That means the CVE is the one
the record is about, not one of several CVEs listed together.

| #   | vuln_key        | commit                                            | grade  | records (CVE count; aliases)                                                            | own record? |
| --- | --------------- | ------------------------------------------------- | ------ | --------------------------------------------------------------------------------------- | ----------- |
| 1   | CVE-2026-59216  | github.com/open-webui/open-webui 386ac95814       | silver | GHSA-74h3-cxq7-vc5q (1; CVE-2026-59216, PYSEC-2026-3592); PYSEC-2026-3592 (1; same CVE) | yes         |
| 2   | CVE-2019-18841  | github.com/ankane/chartkick b810936bbf            | —      | GHSA-5pm8-492c-92p5 (1; CVE-2019-18841)                                                 | yes (1)     |
| 3   | CVE-2023-36238  | github.com/bagisto/bagisto 2a24098cb5             | —      | GHSA-pmc7-hmmw-g96q (1; CVE-2023-36238)                                                 | yes         |
| 4   | CVE-2024-28123  | github.com/wasmi-labs/wasmi f7b3200e9f            | —      | GHSA-75jp-vq8x-h4cq (1; CVE-2024-28123)                                                 | yes         |
| 5   | CVE-2020-12760  | github.com/opennms/opennms pr:2983                | —      | GHSA-853f-x27w-8r74 (1; CVE-2020-12760)                                                 | yes         |
| 6   | CVE-2021-27906  | github.com/apache/pdfbox 8c47be1011               | —      | GHSA-6vqp-h455-42mr (1; CVE-2021-27906)                                                 | yes         |
| 7   | CVE-2026-69203  | github.com/http4s/http4s 4983de1f93               | —      | GHSA-9vwc-pc8p-253q (1; CVE-2026-69203)                                                 | yes         |
| 8   | OSV-2026-733    | gitlab.freedesktop.org/poppler/poppler 81ed6a3899 | —      | OSV-2026-733 (0; none)                                                                  | yes (2)     |
| 9   | CVE-2024-41131  | github.com/sixlabors/imagesharp pr:2754           | —      | GHSA-63p8-c4ww-9cg7 (1; CVE-2024-41131)                                                 | yes         |
| 10  | CVE-2016-6298   | github.com/latchset/jwcrypto eb5be5bd94           | silver | GHSA-wg33-x934-3ghh (1; CVE-2016-6298, PYSEC-2016-4); PYSEC-2016-4 (1; same CVE)        | yes         |
| 11  | CVE-2026-44889  | github.com/pylons/webob 1f681a4f17                | —      | GHSA-fh3h-vg37-cc95 (1; CVE-2026-44889, PYSEC-2026-251)                                 | yes         |
| 12  | CVE-2025-1296   | github.com/hashicorp/nomad dc482bf905             | silver | GHSA-c3q9-q986-vrwh (1; CVE-2025-1296, GO-2025-3510); GO-2025-3510 (1; same CVE)        | yes         |
| 13  | CVE-2026-63003  | github.com/django-cms/django-cms 3e1ccf7573       | silver | GHSA-6x92-6vx4-5fwr (1; CVE-2026-63003, PYSEC-2026-3821); PYSEC-2026-3821 (1; same CVE) | yes         |
| 14  | CVE-2024-3884   | github.com/undertow-io/undertow pr:1894           | —      | GHSA-6h4f-pj3g-q8fq (1; CVE-2024-3884)                                                  | yes         |
| 15  | CVE-2024-52581  | github.com/litestar-org/litestar 53c1473b5f       | silver | GHSA-gjcc-jvgw-wvwj, PYSEC-2024-178, PYSEC-2026-1944 (each 1; CVE-2024-52581)           | yes         |
| 16  | CVE-2011-4596   | github.com/openstack/nova ad3241929e              | silver | GHSA-qr62-r9xc-r2gj (1; CVE-2011-4596, PYSEC-2026-881); PYSEC-2026-881 (1; same CVE)    | yes         |
| 17  | CVE-2026-56750  | github.com/go-gitea/gitea de4b8277e9              | silver | GHSA-rgv6-xp99-6mgj (1; CVE-2026-56750, GO-2026-6072); GO-2026-6072 (1; same CVE)       | yes         |
| 18  | GO-2026-5231    | github.com/dexidp/dex 204dbb2e3f                  | —      | GO-2026-5231 (0; GHSA-7qjx-gp9h-65qj)                                                   | yes (2)     |
| 19  | CVE-2026-111765 | github.com/a2aproject/a2a-java 2a36530d75         | —      | GHSA-4fpj-g9jf-9rgg (1; CVE-2026-111765)                                                | yes         |
| 20  | CVE-2026-47142  | github.com/mantisbt/mantisbt 6ad20bea2e           | —      | GHSA-mw6p-33vw-46cc (1; CVE-2026-47142)                                                 | yes         |

**Result: 20 of 20 are the advisory's own record.** In every row the record names exactly one CVE (or none), and the
row's vuln is that CVE (or the record itself). The record's title and text describe that one vulnerability.

- (1) Chartkick's GHSA text says "Affected versions of `@polymer/polymer`", a copy error in the upstream text. The
  title, package and CVE-2019-18841 are all the chartkick prototype pollution, so the CVE is still its own.
- (2) The record names no CVE. The row is keyed to the record's own id, which is trivially its own record.
- 7 of the 20 are `silver`, the rows that matter for gold. This check is about guard (a) only: whether a commit is
  right is for guard (b) and the blind sample.

## Part 2: 403 kinds

| Answer from a GitHub host                              | Before (#88)                        | Now                                          |
| ------------------------------------------------------ | ----------------------------------- | -------------------------------------------- |
| 429                                                    | host stopped to midnight            | same                                         |
| 403 + `X-RateLimit-Remaining: 0` (or unreadable)       | host stopped to midnight            | same                                         |
| 403 + `Retry-After`                                    | host stopped to midnight (or later) | same                                         |
| 403, body names a secondary limit or abuse detection   | host stopped to midnight            | same                                         |
| 403, body "API rate limit exceeded"                    | host stopped to midnight            | same (now named, not only by status)         |
| 403, body "login attempts" (lockout of the token)      | host stopped to midnight            | same                                         |
| 403 blocked / DMCA / private / SSO, no rate-limit sign | host stopped to midnight            | **that request fails (`http` 403); no stop** |
| any status with low remaining (< 20% of limit)         | every host stopped to the reset     | same                                         |

How fix-reach uses this:

- A repo 403 used to end the tick, after the guard had stopped GitHub for the day. Now it closes every commit of
  that repo (final `error`, never asked again) and goes on with the next repo.
- A repo is closed only once a later answer shows the token still works, or at the end of the tick.
- 403s for three different owners' repos, with no normal GitHub answer between, look like the token or account
  being refused (a suspended account, an edge block). Then nothing is closed and the job pauses, as it does on a
  401. One owner's repos (an org with SSO, a takedown) sit next to each other in repo order and do not count twice.
- A 429 or a rate-limit 403 still ends the tick and leaves the row for later.

## Testing

- `pnpm build` (Biome, check-no-fetch, `tsc`, unit tests): green, 2,222 tests passed and 3 skipped.
- New and changed tests:
  - `packages/core/src/github-budget.test.ts`: every 403 kind through `isRateLimit403`, `githubStopFor` and
    `recordGithubResponse` on the fake D1.
    - Rate limit, which stops and refuses: remaining 0 (with and without a limit), remaining unreadable,
      Retry-After in seconds and as a date, a secondary body, abuse detection, the primary body.
    - About the repo, which stops nothing and is not refused afterwards: blocked, DMCA, private, SSO, and a bare
      403.
    - Low remaining on a repo 403 still stops every host, and a 429 is unchanged.
    - The existing 403 tests now send a rate-limit 403.
  - `packages/patterns/test/github-guard.test.ts`, through `request()`:
    - Blocked, DMCA, private and SSO fail as `http` 403. There is no stop, and the next request to the host is
      sent, with or without the shared guard.
    - Remaining 0, Retry-After, a secondary limit and a primary limit fail as `github-budget`, stop the host, and
      the next request is not sent.
  - `apps/collector/test/fix-reach.test.ts`:
    - For each rate-limit kind, the tick ends, the host is stopped and the row waits.
    - SSO and DMCA repos: one request each, every commit of the repo closed, the next repo checked in the same
      tick, no stop, and the repos are not asked again later.
  - `e2b/jobs/src/jobs/fix-commits-backfill.test.ts`:
    - A done round-1 state with every row's `cves` NULL makes one new walk. It sends exactly those rows as
      upserts with a number, no deletes, keeps the day's spend, and logs `new round`. The next run sends nothing.
    - `parseState`: no round reads as 1; round 0, 1.5, `'2'` and 3 are rejected.
  - Workers (run in Witness, `make ci`):
    - `packages/db/test/github-budget.workers.test.ts`: a blocked-repo 403 writes no `github_host_stop` row on real
      SQL, and a rate-limit 403 writes one.
    - `apps/collector/test/fix-reach.workers.test.ts`, on D1: a repo 403 closes the repo with no stop row while
      the next repo is checked, and a rate-limit 403 writes the stop rows `*` and `api.github.com` and the rows
      wait.

## Review

A fresh-context reviewer read the diff, SPEC and PROOF, and ran the pure unit tests (70 passed).

- **Important, fixed.** A 403 that refuses the whole token or account (a suspended account, the "Maximum number of
  login attempts exceeded" lockout, an edge block) would have been read as one repo's 403. fix-reach would then
  close up to 150 repos a tick for good, while still sending requests GitHub refuses.
  - The guard now also counts "login attempts", "rate-limit", "ratelimit" and "too many requests" in a 403 body as
    a rate limit.
  - fix-reach holds a closed repo until a later answer shows the token still works.
  - After `REACH_FORBIDDEN_STREAK` (3) 403s in a row it closes nothing and pauses.
  - New tests cover this in core and fix-reach.
- **Round 2, important, fixed.** Repos come in repo order, so three blocked repos of one owner would pause the job
  again after every unpause. The streak now counts different owners. Only an answer that is not a refusal or a 5xx
  resets it or closes held repos, so an `unsupported` row or a timeout no longer counts as proof that the token
  works (round-2 nit, fixed). There is a new test for one owner's adjacent blocked repos.
- **Nit, fixed.** Comments in `errors.ts`, `types.ts` and `step.ts` still said any 403 stops a host.
- **Nit, closed as intended.** In a dry run against a round-1 state, `counts.pass` shows the new round's `hot`. The
  dry run counts the walk that the next real run would do, so that is the right pass to show. A dry run writes no
  state.
- **Checked and fine:**
  - In `http.ts`, a non-rate-limit 403 reaches the generic `http` error. Redirect, credential, non-GitHub and 503
    paths are unchanged.
  - The `forbidden` set and the `wholeRepo` UPDATE are right.
  - Rounds: a state with no `round` is read as round 1, the round restarts the walk only once, `writesToday` is
    kept, and only NULL rows are sent again.

## Risk

- **Missing a rate-limit 403 would cost more GitHub requests.** The rule fails closed:
  - any Retry-After counts;
  - remaining 0 or an unreadable remaining counts;
  - any body that names a rate limit or abuse detection counts.

  GitHub documents these signs for primary and secondary limits. The low-remaining stop of every host still applies
  to every response, 403s included. A repo 403 is never retried; each costs one request.
- **Round 2 writes about one day's cap** of the D1 write budget. It runs as round 1 did:
  - started by hand, once a day;
  - not on days a first-load or `affected-backfill` is loading;
  - after a dry run (`dryRun: true`), which reads and counts without writing the state.

  A record whose rows already match writes nothing.
- **`own_record` changes from 0 to 1** on about 46,000 rows. This changes no grade, because
  `ADVISORY_GOLD_CLEARED` is `false`. fix-reach orders its to-do list by `own_record` first, so those rows are
  checked first.

## How to revert

- Revert the commit.
- **Guard:** reverting brings back the stop on any 403. Nothing is stored that depends on the change.
- **Backfill:** a reverted job ignores the state's `round` field (its `parseState` builds the state from known
  fields only) and goes on from `after` as round 1 would. The rows round 2 wrote are correct, so nothing needs to be
  undone. To stop round 2 midway, stop starting the job.
