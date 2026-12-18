# Fix commits from repository advisories (#99): blind hand check on staging (18 Dec 2026, evening)

This is a blind hand check of the fix commits that #99's new GitHub paths add. The paths are `github-repo-advisories`
records, commit links in the advisory text (`ref_web`) and merged own-repo PRs (`ref_other`). The method is the one in
`docs/evidence/staging-2026-12-18b/handcheck/` (§17 of that README): a fixed-seed random sample, packets with no
grade or origin, two blind judges, and Wilson 95% intervals.

Everything was read on 18 Dec 2026 between 13:00 and 14:00 UTC:

- staging D1 with `wrangler d1 execute <db>_staging --remote --json` (SELECTs only), from `main` `3f8ef43`;
- GitHub with `gh api` (read-only REST, about 200 requests, 0.6 s apart).

No local server or database was run, and nothing was written to staging. No code changes are in this PR.

## 1. Staging stores no fix commits from #99 yet

`fix_refs` holds **1,078** rows of source `github-repo-advisories`, over 449 vulnerability keys:

- 546 `pr`;
- 461 `ref_other`, the merge commit of a merged own-repo PR;
- 71 `ref_web`, a commit link in the advisory text.

But no `fix_commits` row names `github-repo-advisories` in its evidence. 872 of the refs have no `fix_commits` row at
all. The other 206 match a row that other sources made, and that row's evidence does not include the repository advisory.

**Cause.** Rows written by a source's in-Worker run never get `fix_commits` derived from them:

- The collector's step (`apps/collector/src/step.ts:321`) writes the linker's rows, `fix_refs` included, with
  `writeRows`.
- Only the loader's chunk path (`apps/loader/src/consume.ts:102`) calls `deriveFixCommitsFor`. That path handles a
  job's inbox chunks.
- `github-repo-advisories` runs in the Worker, so none of its refs has been derived. The same holds for new refs from
  any other source's Worker runs.

§14 of `staging-2026-12-18b` saw the symptom ("New `fix_commits` rows: none yet"). A separate worker fixes the bug.
This PR changes no code.

### The underived refs of every source

The table below counts `fix_refs` rows with no `fix_commits` row of the same (vuln_key, repo, ref). For those 1,058
keys it also gives what the loader's `deriveFixCommits` would write. That function was run read-only over their stored
`fix_refs` and `fix_commits` (`gap/gap.mts`, output in `gap/gap-summary.json`).

| Source | Refs with no row | Newest `record_modified` of those | Rows the derive would add | … of which commits: gold / silver / ungraded | Existing rows it would change |
| --- | ---: | --- | ---: | --- | ---: |
| `cve-list` | **1,878** | 2026-12-16 20:11 | 1,878 | **1,385** / 404 / 0 (+89 PRs) | 0 |
| `github-repo-advisories` | **872** | 2026-12-17 20:36 | 872 | 0 / 0 / 429 (+443 PRs) | 42 |
| `github-advisory-db` | 39 | 2026-12-17 22:23 | 39 | 0 / 0 / 37 (+2 PRs) | 42 |
| `nvd` | 10 | 2026-12-17 20:49 | 9 | 0 / 5 / 3 (+1 PR) | 15 |
| `osv` | 6 | 2026-12-18 11:00 | 6 | 0 / 0 / 3 (+3 PRs) | 31 |

- A row named by several sources counts once for each of them. The derive would delete nothing.
- **CVE List's 1,878 are mostly kernel gold rows** (1,379 of the refs are `git.kernel.org`). They fit CVE List's
  in-Worker catch-up runs of 18 Dec (`staging-2026-12-18b` §5). `fix_refs` records no write path, so the table
  cannot prove which run wrote each ref.
- **This is a lower bound.** It covers only keys where some ref has no row. A key whose every ref has a row, but whose
  row is stale (for example a later record adds evidence or raises confidence), is not counted. Finding those would
  mean deriving all 174,153 rows.

## 2. Population

The rows staging does not store yet were computed read-only, as the loader would compute them (`handcheck/derive.mts`):

1. Read every `fix_refs` and `fix_commits` row of the 449 keys that have a `github-repo-advisories` ref:
   `SELECT * FROM fix_refs WHERE vuln_key IN (SELECT DISTINCT vuln_key FROM fix_refs WHERE source = 'github-repo-advisories')`,
   and the same on `fix_commits`.
2. Run `deriveFixCommits` from `packages/core/src/fix-commits.ts` at `3f8ef43` for each key.
3. Keep the rows it would upsert that name `github-repo-advisories` in their evidence.

| Rows with repository-advisory evidence | New | Already stored (evidence added, grade and confidence unchanged) |
| --- | ---: | ---: |
| Commits, silver (high) | 0 | 60 |
| Commits, ungraded medium | **419** | 35 |
| Commits, ungraded low | **10** | 8 |
| PRs (never graded) | 443 | 103 |

**No gold or silver row comes from #99.** Repository advisories add no grade:

- `ADVISORY_GOLD_CLEARED` is false, so no advisory row can be gold.
- `recordIdentity` counts the copies of one GHSA as one record, so they cannot make a row high, and so silver, by
  agreeing with each other.

The 60 silver rows were silver already. They only gain a repository-advisory entry in their evidence, so they are not
"from" #99, and §17 of `staging-2026-12-18b` sampled that tier.

**Population: the 429 new commit rows** (419 medium, 10 low; 391 `ref_other`, 38 `ref_web`). All 429 have
`own_record = 1`. Its sha256 over (vuln_key, repo, ref) is in `handcheck/sample.json`. There is no gold or silver row
in it, so the draw has one stratum, not one per grade.

## 3. Draw, packets, judges

- **Draw** (`handcheck/draw.py`): `random.Random(2026121901).sample(pop, 100)` over the population sorted by
  (vuln_key, repo, ref). The sample has 98 medium and 2 low rows, and 90 `ref_other` and 10 `ref_web`.
- **Packets:** one text packet per sampled row.
  - The advisory came from `GET /repos/{owner}/{repo}/security-advisories/{ghsa}`: id, CVE, severity, summary, and
    the description capped at 8,000 characters.
  - The commit came from `GET /repos/{repo}/commits/{sha}`: message, file stat, and the diff capped at 14,000
    characters.
  - All 100 were fetched; none failed.
  - Packets carry no grade, confidence, kind or how the link was found. Their sha256 hashes are in
    `handcheck/packets.sha256`. The packets hold third-party text, so they are not committed.
- **Rules:** `handcheck/RULES.md`. These are the 18b rules, with "CVE" read as "advisory". They add one line: a link
  in the description is a lead, and the diff must make the change.
- **Judge 2** was two fresh-context agents, 50 packets each. They saw only `RULES.md` and their packets, wrote their
  verdicts to a file, and returned "done 50".
- **Judge 1** (this session) judged all 100 packets before opening any judge 2 file. The sha256 of judge 1's file was
  taken before judge 2's files were opened, and still matches.
  - While judging, judge 1 changed one verdict, r22, from N to Y. A cut view had hidden the part of the squash
    message that makes connect links single-use. All later packets were read with the full message.

Files in `handcheck/`:

| File | Contents |
| --- | --- |
| `sample.json` | The sample |
| `judge1.tsv`, `judge2.tsv` | Each judge's raw verdicts |
| `verdicts.tsv` | Both judges' verdicts and reasons, merged (`stats.py`) |
| `settled.tsv` | Each settled verdict and its error type |
| `precision.json` | The numbers below |

## 4. Results

| | Y / P / N / U | Strict precision Y/(n−U) | Wilson 95% |
| --- | --- | ---: | --- |
| Judge 1 | 74 / 3 / 23 / 0 | 0.740 | [0.646, 0.816] |
| Judge 2 | 75 / 4 / 21 / 0 | 0.750 | [0.657, 0.825] |
| Both judges Y | 74 of 100 | 0.740 | [0.646, 0.816] |
| **Settled** | **75 / 3 / 22 / 0** | **0.750** | **[0.657, 0.825]** |
| Settled, counting P as correct | 78 of 100 | 0.780 | [0.689, 0.850] |

- **Agreement:** 98 of 100, Cohen's κ 0.949.
- **By kind (settled):**
  - `ref_other` (merged-PR commit): 66 of 90, 0.733, Wilson [0.634, 0.814].
  - `ref_web` (commit link in the text): 9 of 10, 0.900, Wilson [0.596, 0.982].
- **By grade:** gold and silver have no rows (§2). The whole sample is ungraded, 98 medium and 2 low.
- **The 95% lower bound is 0.657.** For comparison, silver measured 0.847 (`staging-2026-12-18b` §17), and gold
  needs 0.95.

**The two disagreements, and how they were settled.** Each judge read the other's reason and the packet again.

- **r74** (open-webui GHSA-vrhc-3fr6-pc3c): judge 1 said N, judge 2 said Y. **Settled Y.** The advisory itself says
  the shared-chat branch of `has_access_to_file`, which is not gated on `access_type`, is what lets the forged link
  pass the delete check. The commit gates that branch on read. That is real fixing work for one of the two impacts,
  which `RULES.md` counts as Y, even though the forged attachment itself is not stopped.
- **r94** (dify GHSA-cg9f-q34p-p9h3): judge 1 said N, judge 2 said P. **Settled N.** The advisory's own note says the
  fix is dify#4231, and that #2400 only "originally introduced" proxy support, nine months before the report. #2400
  was not prepared for this fix. N and P both count as failures, so strict precision is the same either way.

## 5. Error types

All 25 settled failures (22 N, 3 P) link the right repository, because own-repo PRs are the only kind of link. In
each, the commit belongs to a PR or link that the advisory names for some reason other than "this is the fix".

| Error type | Rows | What the advisory text did |
| --- | ---: | --- |
| **`#N` in the text that is not a PR reference** | 5 (N) | r1 "Lookup #1", r8 a PHP stack-trace frame `#1`, r18 the reporter's finding "#5", r37 "attack vector #1", r39 a footnote anchor `(#3-0)`. Each resolved to an ancient merged PR #1, #3 or #5 (a README badge, a CI workflow, a dependency bump, the SDK's first import). |
| **PR named as the origin or the context of the bug** | 10 (N) | Introduced by (r11 #1964, r72 #1573, r75 #3411, r87 #1551, r96 #1690), root cause (r59 #5417), "no authentication until" (r50 #10977), "proxy support originally introduced in" (r94 #2400), the nearest earlier item (r40 #5054), and the change under review when the bug was found (r91 #3897). |
| **PR named as an earlier, incomplete or sibling fix** | 6 (N) | The "incomplete fix of …" advisories link the first fix (r76 #5886, r80 #935, r2 #4631, r19 #10989). The sibling product's fix (r60, the fetch server's #5238 for the everything server). The v2 fix for a v1 advisory (r98 #2875). |
| **Companion commit listed as a fix** | 3 (P) | Listed as fix commits by the advisory, but a CHANGELOG line only (r81), a host-allowlist widening (r46), or the follow-up that fixes sibling advisories (r79 #7457). |
| **Deploy revision instead of the fix PR** | 1 (N) | r99: "fixed and deployed in `8c2de6c`". That commit is the other advisory's PR (#3684); this advisory's fix is #3683. |

What the error types point to:

- **`#N` that is not a PR reference.** `ownRepoPrs` takes any bare `#N` and keeps it if the PR is merged. In 5 of
  90 `ref_other` rows, the `#N` was a list number, a stack frame or an anchor, and low numbers are always merged PRs.
  Requiring `PR #N`, `pull/N` or `owner/repo#N`, or a word boundary that excludes `(#…)` anchors and stack traces,
  would remove these.
- **PR named as origin, context or earlier fix (16 rows).** These advisories link the PR that introduced or
  half-fixed the bug, often in "Introduced by", "Root cause", "The fix for … (#N) … is incomplete", or "v2's fix
  (PR #N)". A link-only parser cannot tell these apart without reading the sentence. Two cheap signals:
  - the PR merged long before the advisory's affected range ends (r11, r72, r75, r87, r94);
  - the PR number appears next to "introduced", "incomplete", "until", "root cause" or "regression".
- **Companion commits** are harmless for "is it fixed", but they are not the fix.

**Exposure.** `GET /v1/fixes` returns advisory rows of `medium` and above by default (`docs/fix-commits.md`). All 419
new medium rows would be served once the missing derive is fixed. At the measured precision, about 1 in 4 of them is
not the fix. Before the derive bug fix is deployed, consider one of these:

- make `ref_other` from bare `#N` **low** (served only on request);
- or tighten `ownRepoPrs` as above and measure again.

## 6. The bench's 120 GHSA-only bugs

The bench is `Motiontic/agentic-bench` `fixit/new-candidates.jsonl` at `3633fc2`. It has 198 bugs, and 120 of them
name no CVE. The staging inputs were read on 18 Dec at 13:20:

- `advisories` rows whose `source_id` is one of the bench's 136 GHSA ids;
- every `fix_refs` and `fix_commits` row of their keys.

`bench/bench.mts` derives the rows read-only, as in §2. Per-bug results are in `bench/bench-ghsa-only.json`.

| Bench GHSA-only bugs (120) | Count |
| --- | ---: |
| In staging `advisories` | **62** (58 from `github-repo-advisories` only, 4 from `github-advisory-db`) |
| … not yet loaded | 58 |
| **Correct fix commit stored in `fix_commits` now** | **4** (the 4 reviewed advisories) |
| Exact bench fix commit once the derive runs (read-only computation) | **44** (all medium, all `own_record`) |
| Correct fix commit once the derive runs | **45** |
| In staging but with no fix commit even after the derive | 17 |

- **Why 58 are not loaded yet.** `github-repo-advisories` has had one run: 12:01–12:30, which ended paced
  (`github-deferred`) after 97 steps. It loaded 2,885 of the watchlist's 3,922 advisories. It continues from its
  saved cursor on its next run.
- **The 44** match the bench's fix commit exactly. 12 of them are also in the blind sample, and both judges said Y on
  all 12.
- **The 45th** is GHSA-2mw6-h564-86wv (doobidoo/mcp-memory-service). The derived row is `c5796d8`, PR #1558 "enforce
  graph write scope", whose diff adds `changelog.d/ghsa-2mw6.fixed.md`. That is the fix. The bench's fix commit
  `42f19a30` is the commit the advisory says made the hidden action work ("became operational … when commit
  42f19a30 corrected its storage lookup"). **The bench label is wrong** (it is marked `hand_check: matches`).
- **The 17 with no fix commit** have no `fix_refs` row at all: their advisory text names no commit or PR. 14 of them
  are `0xJacky/nginx-ui` advisories.

#99 measured 120 of 120 bugs found and 151 bench bugs with the exact fix. That was a local run over the full GitHub
data (`docs/evidence/repo-advisories-2026-12-18.md` §3). Staging is behind it for two reasons: the first pass is
incomplete, and nothing has been derived.

## Open items

1. **Missing derive on the in-Worker path** (§1): no `fix_commits` row is made from `fix_refs` that a Worker run
   writes. At least 1,385 kernel gold and 404 silver CVE List rows are missing, plus every repository-advisory row.
   Assigned to a separate worker. Once it is fixed, the stored refs need a one-time derive over the affected keys.
2. **Precision of `ref_other` from bare `#N`** (§5): 0.733 [0.634, 0.814], served by default as medium. Tighten
   `ownRepoPrs`, or grade those rows low, before the derive fix reaches staging.
3. **The first pass of `github-repo-advisories` is incomplete**: 2,885 of 3,922 advisories, and 58 of the 120 bench
   bugs are not loaded yet. Check after its next runs.
4. **Bench label:** GHSA-2mw6-h564-86wv's fix commit in `agentic-bench` should be `c5796d8`, not `42f19a30` (§6).

## Reproduce

The commands below use `$EV` for this folder.

```sh
EV=docs/evidence/staging-2026-12-19-repo-advisories

# D1 (read-only), after `node scripts/wrangler-config.mjs staging api`
./node_modules/.bin/wrangler d1 execute ti_advisories_staging --remote --json \
  -c apps/api/wrangler.deploy.jsonc --env staging --command "<SQL in §1, §2, §6>" > refs.json

# Derive read-only, then draw and score
node --experimental-strip-types $EV/handcheck/derive.mts "$PWD/packages/core/src/fix-commits.ts"   # in the folder holding refs.json, stored.json
python3 $EV/handcheck/draw.py pop-new-commits.json $EV/handcheck
python3 $EV/handcheck/stats.py $EV/handcheck/sample.json \
  $EV/handcheck/judge1.tsv $EV/handcheck/judge2.tsv $EV/handcheck
```
