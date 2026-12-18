# Repository advisories, fix commits and unreviewed advisories (18 Dec 2026)

Steps 2 to 5 of dispatch task_47e1a62812e5. Step 1 (the 2024-2026 reviewed gap) is in
`ghsa-2024-gap-2026-12-18.md` and PR #98. Owner's scope: only advisories published 2024 or later.

All numbers were read on 18 Dec 2026:

- staging D1 with `wrangler d1 execute … --remote` (SELECTs only);
- a sparse clone of `github/advisory-database` at `c8652e0`;
- the GitHub REST API (read-only, the owner's token);
- the agentic bench's `repo_list` and its 198 gold bugs.

No local server or database was run, and nothing was written to staging.

## 1. Step 2: GHSA-only advisories are first-class entries

This already works on `main`; no code change was needed.

- `packages/linker/src/link.test.ts` `(g)` shows a GHSA-keyed entry merging into its CVE when the CVE appears later,
  and the GHSA joining the aliases.
- The public API's resolve and search-alias tests cover the lookup by GHSA id.

Live check against the staging API:

| Request                             | Result                                                     |
| ----------------------------------- | ---------------------------------------------------------- |
| `/v1/entries/GHSA-298x-3jqf-3wvc`   | the GHSA-keyed entry, kind `ghsa`                          |
| `/v1/entries/GHSA-22wc-j8c9-7gxg`   | `CVE-2026-144395`, with the GHSA in `aliases`              |
| `/v1/search?q=<either id>`          | the right entry first; lower-case input gives the same hit |

PR #98 adds the 1,079 missing 2024+ reviewed advisories as entries of this same kind.

## 2. Step 3: repository security advisories from a watchlist

Source `github-repo-advisories`, pattern `repo-advisories`, parser `github-repo-advisory`.

- **Watchlist** (`packages/sources/src/watchlists/agent-tools.ts`): the bench's 228 `repo_list` repos, which include
  the ARI-42 list. Three return 404 and are left out (`agions/taskflow-ai`, `roomi-fields/gemini-notebook-mcp`,
  `that1drifter/browse-mcp`), leaving 225.
- **API:** `GET /repos/{o}/{r}/security-advisories?state=published&sort=updated&direction=asc`, through the GitHub
  guard with the token. No HTML is read.
  - Each repo is read oldest update first. The pattern keeps GitHub's `after` cursor and the last advisory handed on,
    so a repo with more advisories than one step can read (openclaw has 723) resumes and misses none.
  - A repo that answers 404, 410 or 451 is skipped for that pass.
- **Fix links:** these advisories carry no `references` list. Fix links are taken from the description:
  - full commit and PR URLs;
  - `owner/repo#N` and bare `#N` for the advisory's own repo. Each is read once with `GET /pulls/{n}` and kept only if
    it was merged, with its `merge_commit_sha`.

  An advisory that already names a full commit of its own repo gets no PR reads.

| Measure                                                     |  Count |
| ----------------------------------------------------------- | -----: |
| Published repository advisories on the watchlist            |  3,932 |
| … published 2024 or later                                   |  3,922 |
| … 2024+ and not in the reviewed database                    |  1,861 |
| … of those, with no CVE                                     |  1,563 |
| Bench GHSA-only bugs                                        |    120 |
| … already in staging (reviewed)                             |      4 |
| … found by repository advisories                            | **120** |

Cost:

- **First pass:** about 316 list pages and 733 PR reads, about 1,050 requests. With the guard's 1,000-request hourly
  share and ten repos a step, it is spread over a few hours.
- **Steady state:** about one list request per repo per day (225), plus a PR read for each new advisory that names a
  PR but no commit.

## 3. Step 4: fix commits from advisory references and linked PRs

`scripts/measure-bench-fixes.test.ts` runs the real parser, `fixRefRows` and `deriveFixCommits`, then checks each
bug's gold fix commit and whether it is reachable. Every number in this section is printed by one run:

```sh
BENCH_DIR=<folder> GITHUB_TOKEN=<token> BENCH_OUT=per-bug.json npx vitest run scripts/measure-bench-fixes.test.ts
```

Inputs in `BENCH_DIR` (the script's header gives each file's exact query):

- **Bench:** `new-candidates.jsonl` from `Motiontic/agentic-bench` at `3633fc2` (`fixit/new-candidates.jsonl`, 198
  bugs with repo, gold fix commit, CVEs and advisory ids).
- **Staging** (`wrangler d1 execute ti_advisories_staging --remote --json`, SELECTs on 18 Dec 2026):
  `st/bench-adv.json` (the `advisories` rows of the bench's ids, for their entry keys) and `st/bench-fixrefs.json`
  (every `fix_refs` row of those keys).
- **GitHub** (read-only REST, 18 Dec 2026): `repoadv/*.json`, every published repository advisory of each watched
  repo; `prmerges.json`, the merge commits of the own-repo PRs the pattern would read.
- **Reachability:** `reach.json`, the `compare/HEAD...<sha>` status of each hit. The script asks GitHub for any
  commit missing from it (with `GITHUB_TOKEN`), using `fix-reach`'s rule: `behind` or `identical` is reachable,
  `ahead` or `diverged` is not.

| Bench bugs (198) with the exact gold fix commit | Before | After |
| ----------------------------------------------- | -----: | ----: |
| Exact fix commit                                |     28 | **151** |
| … with `own_record`                             |      — |   150 |
| … exact, `own_record` and reachable             |      5 | **114** |

- "Before" is staging's fix refs alone (28). Staging's `fix_commits` table holds 27 of them.
- Confidence of the 151: 2 high, 143 medium, 6 low. It is the same with the GHSA dedupe below.
- 98 of the 151 are GHSA-only bugs.
- Compare status of the 151 (today's default branch): 115 behind, 33 diverged, 3 ahead.
- Only one bench hit depended on a short-SHA link, so no short-SHA lookup was built.

**One GHSA is one record.** A repository advisory, its reviewed copy in `github-advisory-db` and OSV's mirror carry
the same maintainer text under the same GHSA id. `deriveFixCommits` now counts them as one record
(`recordIdentity`), so they can no longer make a commit `high` (and silver) by agreeing with themselves. On staging,
none of the 12,878 `high` advisory rows rests on such copies alone, so no stored row changes.

## 4. Step 5: unreviewed advisories (measured, not loaded)

| Unreviewed advisories published | Count   |
| ------------------------------- | ------: |
| 2024                            | 35,936  |
| 2025                            | 44,775  |
| 2026                            | 106,304 |
| **Total**                       | 187,015 |

- All of them name a CVE. None is withdrawn, and none lists an affected package.
- 180,583 (96.6%) are already a CVE in MTI.
- 6,432 are not:
  - 3,243 have 2024-2027 CVE ids, and a sample of 20 were all REJECTED at cve.org;
  - the rest have older (cold) CVE ids, mostly 2016-2017.
- None of the bench's GHSA ids is unreviewed.

**Recommendation: do not load them.** They add no package data, no fix links and no new vulnerabilities beyond
rejected or cold CVEs. If GHSA aliases on CVE entries are wanted later, an alias-only load is the option: about
180,000 alias rows, with no new entries.
