# Fix commits from the CVE sources: hand check (2026-12-17)

SPEC `fix-sources-cve`, part E. This directory checks the rows this branch's parsers derive from the real
upstream files: the kernel CNA's git ranges (origin `cna_git`) and NVD's `Patch`-tagged commit and PR links
(origin `patch_ref`).

## Inputs

| Input | Version | Notes |
| --- | --- | --- |
| Kernel CNA records, `git.kernel.org/pub/scm/linux/security/vulns.git` | commit `16bed11a3a615311f94623e328a99128ee7ce608` (2026-12-16) | 21,352 files under `cve/published/`. None carry `datePublished`/`dateUpdated`; the dates come from NVD, as in the backfill job. |
| NVD yearly feeds, `nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz` | 2002–2026, feed timestamps 2026-11-12 to 2026-12-10 | 444,338 CVE entries. |
| Advisory rows on staging | `fix_commits` dump of 2026-12-17 07:24Z (part 1, `../fix-commits-2026-12-17/`) | Its `evidence` column rebuilds the advisory `fix_refs` rows, so a commit an advisory already names stays origin `advisory`, as it will in the loader. |

## Population

`handcheck-rows.ts` runs this branch's `parseNvd`, `parseCveRecord`, `fixRefRows` and `deriveFixCommits` on those
inputs. The command is `node build.mjs`-style esbuild bundle, then `node hc.mjs <data> <dump> <out>`. Its output:

```json
{"stats":{"nvdEntries":444338,"nvdWithFixes":35335,"kernelFiles":21352,"kernelWithFixes":21034,"noDate":318},
 "fixRefRows":202637,
 "split":{"cna_git/high":112225,"patch_ref/medium":11972,"patch_ref/low":3645,
          "advisory/high":4014,"advisory/medium":7259,"advisory/low":4923},
 "written":127842}
```

- The rows file holds 127,842 `cna_git` and `patch_ref` rows: 75.7 MB, sha256
  `4c7a10c7a2a48f533a14fb27119679704a092d23d08333da86a82711db800f6e`. It is not committed because of its size.
- 318 kernel CVEs have no NVD entry yet (`noDate`), so they give no rows. The 3-hourly `cve-list` run picks them up
  from cvelistV5 once they are published there.
- 16,196 rows the CVE sources also name are commits an advisory already names. They stay `advisory`, with the
  confidence #80's rule gives over the advisory rows alone.
- All 21,034 kernel CVEs that have dates give at least one fix (the kernel CNA lists one fixing commit per stable
  branch).

## Sample

`draw_sample_cve.py`, seed **20261217**: 100 `cna_git` rows by simple random sampling, plus 100 `patch_ref` rows
(50 medium, 50 low; each tier drawn at random within itself). The rows sort by (origin, vuln_key, repo, ref)
before drawing. The sample is in `sample-cve.json`, one verdict per row in `verdicts-cve.tsv`, and the totals in
`precision-cve.json`.

How each row was judged:

- **cna_git**: each commit was fetched from git.kernel.org as a plain patch
  (`<repo>.git/patch/?id=<sha>`, 1 request per second). The check is mechanical: the commit exists in the stable
  repo and its subject equals the CVE's title (the kernel CNA titles each CVE after its fix commit). 79 of 100
  carry an `[ Upstream commit … ]`/`commit … upstream` backport line. 10 rows (drawn with the same seed) were
  also read by hand; all 10 are the described fix.
- **patch_ref**: Part 1's method. Each commit was fetched anonymously and shallowly (`fetch_one.sh` in
  `../fix-commits-2026-12-17/`, 2 seconds apart), or as a PR head ref. The diff and message were read against
  NVD's description. The three short or truncated SHAs that a shallow fetch cannot resolve (rows 100, 119, 121)
  were read from the commit's `.patch` page instead. Those 3 requests go against rule 3 in
  `docs/fix-commits.md` (never a `.patch` page), which binds MTI code and its consumers, not this one-off check.
  They are recorded here so nobody reads them as allowed. All GitHub traffic for this check was 97 anonymous
  shallow fetches and those 3 page requests, paced at 2 seconds, from the operator's machine. None came from MTI
  code.
- Verdicts: **Y** the fix, or one commit of a multi-commit fix. **P** partial, companion or preparatory.
  **N** not the fix. **U** could not be read; U rows are excluded from the denominator. "Strict" counts Y only;
  "lenient" counts Y and P. Intervals are 95% Wilson.

## Precision

| Origin / tier | n | Y | P | N | U | Strict | 95% interval | Lenient |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `cna_git` (all high) | 100 | 100 | 0 | 0 | 0 | 100% | 96.3–100% | 100% |
| `patch_ref` medium | 50 | 41 | 3 | 3 | 3 | 87.2% (41/47) | 74.8–94.0% | 93.6% |
| `patch_ref` low | 50 | 46 | 2 | 2 | 0 | 92.0% (46/50) | 81.2–96.8% | 96.0% |
| `patch_ref` low, commits only | 16 | 13 | 2 | 1 | 0 | 81.3% | | |
| `patch_ref` low, PRs only | 34 | 33 | 0 | 1 | 0 | 97.1% | | |

Weighted by tier size (11,972 medium, 3,645 low), `patch_ref` strict precision is **88.3%**.

The five N rows are each wrong in a different way:

- 128: a changelog-only release commit.
- 137: a path-traversal fix linked to an XSS CVE.
- 148: the merge of an unrelated Windows clipboard PR.
- 163: a PR number that now points to an unrelated PR.
- 193: a documentation-only commit.

## What this shows and what it does not

- `cna_git` is as precise as the best advisory tier in part 1. The check behind it is mostly mechanical (title
  equals commit subject), so it shows the mapping is right. Only the 10 rows read by hand show the commits are
  real fixes, but the kernel CNA writes each CVE from its fix commit.
- `patch_ref` is about 88% precise. The medium/low split inside it does not separate precision: low scored higher
  than medium in this sample, though the intervals overlap. The tier labels follow the SPEC rule and are not tuned
  to this result. That is an open point for the owner, below.
- Not verified:
  - A second judge.
  - Non-kernel CVE List patch links. They come only from the live `cve-list` run, so this sample has none.
  - NVD's patch tags on other git hosts beyond the three seen here (github.com, gitlab.com, git.kernel.org).
  - Any staging load. The backfill has not run, because this branch is not deployed.

## Open points for the owner

1. Should `patch_ref` keep two tiers, or be a single `low`? The data does not support medium above low.
2. Kernel CVEs: should `cna_git` count as gold (high) next to advisories, or stay a separate tier, as now?
   API callers get them only with `origin=cna_git` or `origin=any`.
