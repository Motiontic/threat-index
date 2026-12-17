# Fix commits on staging: counts, AC 17 and a 100-row precision check (2026-12-17)

Evidence for PR #80 (`fix-commits`) on staging, and the baseline for the `fix-sources-cve` loop. Every number
below names the command or file that produced it.

## 1. What ran on staging (nothing was re-run today)

The #80 migrations and the backfill had already been applied on staging on 2026-12-05, before this check:

| Step | Evidence |
| --- | --- |
| Migration `advisories/0006_fix_commits.sql` applied | `SELECT name FROM d1_migrations` on `ti_advisories_staging` lists it (newest) |
| Migration `control/0003_github_budget.sql` applied | same query on `ti_control_staging` |
| Dry run on real OSV zips | job `01M9369F48AT1X6SQ9A2FKG043`, 13:28–13:32 UTC, `counts-01M9369F48AT1X6SQ9A2FKG043.json` |
| Real fill | job `01M936XRQ2BNG68MCXP409BYQS`, 13:40–13:45 UTC, `counts-01M936XRQ2BNG68MCXP409BYQS.json` |
| Backfill state | `lake/state/fix-commits-backfill/state.json` = `backfill-state.json`, `pass: "done"` |
| Two earlier attempts | `01M92XK99DG8H6MW27A6602H2J` failed (timed out), `01M930PZ86Z8A9KPWDXPJ7PQ1J` timed out; they wrote no state |

Read with `wrangler d1 execute <db> --remote` and `wrangler r2 object get threat-index-staging/<key> --remote`.

## 2. counts.json (dry run and fill agree)

- Records walked: **61,297** in 19 ecosystem zips; **36,529** carry at least one fix.
- `fix_refs` by kind: git_range 6,921; ref_fix 3,261; ref_web 35,033; ref_other 2; pr 12,509 (total 57,726).
- Skipped: badSha 4, badRepo 0, introducedRef 7, overCap 0.
- Dry-run confidence split for CVEs published since 2024 (best row per CVE): high 4,276; medium 7,578;
  low 411; PR-only 1,078. The prototype found 11,442 at medium or higher; the dry run predicted 11,854.

## 3. Staging today (2026-12-17 07:24 UTC), `staging-queries-20261217T0724.txt`

| Query | Result |
| --- | --- |
| `SELECT confidence, COUNT(*), SUM(sha IS NULL) FROM fix_commits GROUP BY confidence` | high 12,674 (0 PRs); medium 19,846 (0 PRs); low 13,543 (9,396 PRs); total 46,063 |
| **AC 17**: `SELECT COUNT(DISTINCT vuln_key) FROM fix_commits WHERE vuln_key LIKE 'CVE-%' AND published >= '2024-01-01' AND confidence IN ('high','medium')` | **11,916** (target ≥ 9,000: **passes**) |
| Same, best confidence per CVE | high 4,326; medium 7,590; low-only 1,484 |
| `fix_refs` by source | github-advisory-db 37,973; osv 20,876 (total 58,849) |
| `fix_commits.first_seen` range | 2026-12-05T13:45Z to 2026-12-16T18:04Z: the 3-hourly runs keep adding rows |

The 1,123 `fix_refs` rows above the backfill's 57,726 came from the ongoing 3-hourly runs.

## 4. Precision: 100-row hand check

**Population:** all 46,063 `fix_commits` rows on staging, dumped 2026-12-17.
**Draw:** `draw_sample.py`, seed **20261217**: 34 high / 33 medium / 33 low; inside each tier, proportional to the
row's first ecosystem (largest remainder), then `random.Random(seed).sample` over rows sorted by key.
**Method:** each commit fetched anonymously with `git fetch --depth=2 --filter=blob:none` (2 at a time, paced; no
GitHub API, no `.patch`/`.diff` pages), PRs through `refs/pull/<n>/head`; the advisory text came from staging D1 and
api.osv.dev. Script: `fetch_one.sh`, viewer: `show.py`. One judge (this agent), one pass, no second reviewer.
**Verdicts** (`verdicts.tsv`, one line of reasoning each): Y = the commit fixes this vulnerability; P = part of
the fix set or a release branch carrying it; N = not this vulnerability's fix; U = cannot tell from the commit and
the advisory text.

| Tier (n) | Y | P | N | U | Precision, Y only (95% Wilson) | Y + P |
| --- | --- | --- | --- | --- | --- | --- |
| high (34) | 29 | 1 | 3 | 1 | **85.3%** (69.9–93.6) | 88.2% |
| medium (33) | 29 | 1 | 2 | 1 | **87.9%** (72.7–95.2) | 90.9% |
| low (33) | 29 | 1 | 3 | 0 | **87.9%** (72.7–95.2) | 90.9% |

Inside the tiers:

| Slice | n | Y only | Notes |
| --- | --- | --- | --- |
| high, OSS-Fuzz bisected `git_range` (OSV-YYYY-* ids, no CVE) | 13 | 9 (69.2%) | all 3 high-tier N are here: a CMake language change, a LibWeb painting refactor, a bitbake version bump |
| high, everything else | 21 | 20 (95.2%) + 1 P | 7 git_range from PYSEC/EEF, 14 named by two records |
| low, commits | 10 | 8 (80.0%) | |
| low, PRs | 23 | 21 (91.3%) | the PR is the fix PR in 21; 1 is a release PR |

What this means:

1. **The confidence tiers do not separate precision.** high, medium and low all land at 85–88%; the intervals
   overlap completely. The tier rule is not a quality signal as it stands.
2. **OSS-Fuzz bisection is the weak origin.** OSS-Fuzz `fixed` commits are found by bisecting when a test case
   stopped crashing, so the named commit is often unrelated. They are 4,655 of the 12,674 high rows (37%). They
   never carry a CVE key, so the CVE-facing numbers (AC 17) are not affected.
3. **A defensible "gold" today is: high rows not from OSS-Fuzz.** 20/21 Y and 21/21 Y+P in this sample (8,019 rows
   in the population). n = 21 is small (95% Wilson lower bound 77%). Before selling it as gold, a dedicated draw of
   at least 60 more rows from that slice is needed.
4. Every N in medium and low is a source naming a commit that is not the fix: an `ref_web` link to an older
   refactor (EEF-CVE-2026-82745), a sibling fix in the same repo (openclaw image-gen vs session exporter), a
   different project's fix for the same bug class (python-tuf for the Rust `tough` crate), a release PR, a
   dependency-bump commit.

## 5. Defects found while checking (not fixed in #80)

- `fixUrl` returns only the repo for hosts other than GitHub, GitLab and Bitbucket
  (`packages/core/src/fix-commits.ts`, the final `return repo` of the sha branch): rows on
  `git.ghostscript.com` have `url = https://git.ghostscript.com/ghostpdl` with no commit in it.
- `normaliseRepo` strips `.git`; on `git.ghostscript.com` the stripped URL is not cloneable (`git fetch` asks for
  credentials). git.ghostscript.com was unreachable over `git://` from this network too; the four commits were
  read from the ArtifexSoftware GitHub mirrors.
- One stored SHA is 39 characters (`apache/syncope 726231f…c75bc`): the advisory truncated it. It still resolves as
  a prefix; the API presents it as a full commit.
- Vuln-key split: `GO-2026-6936` aliases `GHSA-pjff-c2wc-f6jm`, whose CVE (`CVE-2026-48769`) appears only as an NVD
  link, so its fix row sits under the GO id, not the CVE.

## 6. Not verified

- A second, independent judge for the 100 verdicts (one judge only).
- Whether each fix commit makes a test pass: this check reads code and advisory text only, it runs nothing.
- Freshness lag (upstream update to our row): not measured here.
- Production: nothing was run or read there.
