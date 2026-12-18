# PROOF: repository advisories from agent-tool repos, with their fix commits

Steps 2 to 5 of dispatch task_47e1a62812e5. Spec: `SPEC.md`. Measurements:
`docs/evidence/repo-advisories-2026-12-18.md`.

**Builds on #98** (merged as `bb5e1f8`; step 1, 2024+ reviewed GitHub advisories reach D1). This branch is based on
`main` at that commit. #98's rule applies here too: a repository advisory makes a GHSA-keyed entry hot, but a
CVE-keyed one only when the CVE's record is in view and not rejected, and it never dates a CVE.

**Fixture redaction:** `fixtures/github-repo-advisories/nginx-ui-commit-links.json` is a real advisory whose
description quoted a PEM private key. The key block is replaced by `<redacted private key>` (and the quoted PEM
markers by placeholders) in every commit of this branch; the fixture still tests the same links.

## Results

| Step | Measure                                                                 | Before |      After |
| ---- | ----------------------------------------------------------------------- | -----: | ---------: |
| 2    | `/v1/entries/<GHSA>` and search for GHSA-only and CVE-merged advisories |  works |      works |
| 3    | Bench GHSA-only bugs (120) in MTI                                       |      4 |    **120** |
| 4    | Bench bugs (198) with the bench's exact fix commit                      |     28 |    **151** |
| 4    | … exact, `own_record` and reachable                                     |      5 |    **114** |
| 5    | Unreviewed 2024+ advisories not already a CVE in MTI                    |  6,432 | not loaded |

- **Step 2** needed no code; it is checked live on staging and by existing tests.
- **Step 3:** the watchlist (225 repos) holds 3,922 published 2024+ repository advisories. 1,861 of them are not in
  the reviewed database, and 1,563 of those have no CVE.
- **Step 4:** of the 151, 150 pass `own_record`, and confidence is 2 high, 143 medium and 6 low. All step 4 numbers,
  reachability included, come from one run of `scripts/measure-bench-fixes.test.ts`. The bench is
  `Motiontic/agentic-bench` `fixit/new-candidates.jsonl` at `3633fc2`, and the staging inputs are two SELECTs on
  `ti_advisories_staging` (the script's header and evidence §3 list them).
- **One GHSA is one record:** copies of a GHSA in `github-advisory-db`, `github-repo-advisories` and OSV count once
  for confidence, so one maintainer text cannot make a commit high or silver. No stored staging row changes (0 of
  12,878 high advisory rows rest on such copies alone).
- **Step 5:** 187,015 unreviewed 2024+ advisories exist. 96.6% are already CVEs in MTI, and of the rest the sampled
  new-id ones were all rejected. Recommendation: do not load; an alias-only load is the option if GHSA aliases are
  wanted.

**Also fixes a latent D1 limit in `/v1/breaches?q=`.** The list query bound every visible source id and then every
`full` source id again: 3 + 49 + 47 = 99 parameters at 55 sources. A 56th source passes D1's limit of 100, and the
query fails (Witness `world.workers.test.ts`, 2 tests). It now binds the short `link` list and uses
`IN (visible) AND NOT IN (link)`, which is the same set as `full`, so it is about 55 parameters and grows by one per
source.

Nothing was deployed, and nothing was written to staging or production. Staging was read with
`wrangler d1 execute … --remote` (SELECTs only), and GitHub with read-only REST calls. No local server or database
was run.

**Sensitive paths (flag for a human reviewer):**

- `packages/linker/src/detect.ts`: `github-repo-advisories` joins `HOT_ADVISORY_SOURCES`, so its 2024+ advisories
  enter D1.
- `packages/linker/src/fixes.ts`: `github-repo-advisories` joins `FIX_SOURCES`.
- `packages/core/src/fix-commits.ts`: `recordIdentity` changes how independent records are counted for confidence.
- `apps/api/src/lib/credits.ts`, `apps/api/src/routes/entries.ts`: an entry's repository-advisory credit names the
  repositories that published it.
- `apps/api/src/lib/world-breach.ts`: the public breach list query (same results, fewer bound parameters).
- `packages/patterns/src/repo-advisories.ts`: new GitHub API reads through the guard (about 1,050 on the first pass,
  about 225 a day after).
- `packages/sources/src/sources/github-repo-advisories.ts`, `DATA_LICENSES.md`: a new source with licence `ask`.
  `ask` ingests, so it runs once deployed. The owner should confirm the licence row.

## Testing

- **Laptop:** `pnpm build` passes: Biome, check-no-fetch, `tsc`, and 194 test files with 2,310 tests (5 skipped).
  Workers tests run in Witness (`make ci`).
- **New tests:**
  - `packages/patterns/test/repo-advisories.test.ts` (7):
    - each advisory handed on once, oldest update first, with the token;
    - an updated advisory handed on again;
    - a 95-advisory repo resumed across steps with none missed, in at most 8 requests;
    - at most ten repos a step;
    - a 404 repo skipped, and pre-`since` advisories not handed on;
    - merged PR commits read, and no PR read when the advisory names its own commit;
    - the PR read cap, with resume.
  - `packages/parsers/test/github-repo-advisory.test.ts` (6), on real advisories in
    `fixtures/github-repo-advisories/`: a GHSA-only record; the CVE case; an `owner/repo#N` fix only when read as
    merged; commit and PR links in any repo, and none for a withdrawn advisory; unsafe repo or id refused; registry
    wiring.
  - `packages/core/src/advisory-text.test.ts`: URL, PR-ref and own-commit extraction, including bad repo names
    (`../x`) and caps.
  - `packages/linker/src/link.test.ts` `(repo-advisory)` (2): a 2026 GHSA-only repository advisory gives an entry,
    an advisory row and fix refs; the same GHSA from both GitHub sources is one entry with two advisory rows.
  - `packages/patterns/test/not-configured.test.ts`: the new pattern refuses a source with no pull block.
  - `packages/core/src/fix-commits.test.ts`: one GHSA in three sources is one record and never makes high (fails
    without `recordIdentity`); a second, different record still does.
  - `apps/api/test/credits-repo-advisory.test.ts` (3): the credit names each publishing repo once, singular and
    plural, and is unchanged when no URL is a repository advisory.
- **Measurement:** `scripts/measure-bench-fixes.test.ts`. It is skipped unless `BENCH_DIR` is set, and it prints
  every step 4 number, reachability included (`GITHUB_TOKEN` to ask GitHub for commits not yet in `reach.json`).

## Risk

- **D1 growth:** about 1,900 entries and their advisory and fix rows once (the 2024+ repository advisories not
  already present), then a few a day.
- **GitHub budget:** the source uses the per-source share of the guard (1,000 an hour), ten repos a step. The first
  pass takes a few hours; after that, about 225 requests a day.
- **Fix quality:** own-repo `#N` refs are kept only when the PR exists and was merged. Medium is the usual confidence,
  and `fix-reach` grades reachability as for every other source.
- **Unreviewed advisories:** these are repository advisories published by maintainers, not reviewed by GitHub. They
  are marked `reviewed: false` and show the repo owner's own severity.

## How to revert

Revert this PR. The source stops; rows it wrote stay and are harmless. To drop them, delete `advisories` rows with
source `github-repo-advisories` and `vulns` rows whose only source is that one. No migration is involved.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
