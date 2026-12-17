# fix-sources-cve: fix commits from the CVE List (kernel git ranges) and patch-tagged CVE/NVD references, gold and silver grades

SPEC: `SPEC.md` (section F records the owner decisions of 2026-12-17). Part 1 (staging numbers and precision for #80)
is in `docs/evidence/fix-commits-2026-12-17/`.

## What changes

- Every `fix_commits` row gets an `origin`:
  - `advisory`: OSV and GitHub Advisory records, as #80 built them.
  - `cna_git`: a CVE record's `versionType: "git"` ranges. The Linux kernel CNA gives the fixing commit per stable
    branch.
  - `patch_ref`: a CVE List or NVD reference tagged `patch` that is a git commit or PR link.
  - Each row's confidence comes from its own origin's evidence only.
- **Grades (owner decision):** `grade` = `gold` for `cna_git` commits and `advisory` `high` commits that do not rest
  on an OSS-Fuzz bisection alone, `silver` for `patch_ref` commits (one tier: the medium/low split is merged), null
  otherwise. `bisected` = 1 marks rows that only OSS-Fuzz records name, one by bisection; they keep `high` but are
  never gold.
- `/v1/fixes` takes `origin` (default `advisory`, so existing callers see what #80 served) and `grade` (`gold`,
  `silver`, `any` default; a grade without an origin reads every origin). Items carry `origin`, `grade` and
  `bisected: true`. MCP `mti_find_fixes` takes `origin` and `grade`, returns all three, and drops items that do not
  match what it asked for (in case it runs against an older API).
- **#80 defects fixed:**
  - `fixUrl` builds the commit page on every host in the data (GitLab instances, Gitea, googlesource, cgit and
    gitweb hosts) and returns null for an unknown host. Such a row is not stored, so `url` is never a bare repo.
    The API rebuilds `url` for every row it serves, so stored bare-repo URLs stop being served at deploy.
  - `normaliseRepo` keeps `.git` except on hosts that serve a repo either way. Two spellings of one repo join, and
    the `.git` spelling is kept.
  - Only full 40-hex SHAs. Short SHAs that cannot be folded are dropped (`badSha`). `parseRef`, the API and the
    MCP refuse shorter ones. Migration 0007 deletes the stored ones: 341 staging rows were non-40-character on
    2026-12-17, including the 39-character syncope SHA.
  - Vuln-key split: an OSV or GHSA record with no CVE alias but exactly one linked NVD, cve.org or MITRE CVE page
    keys its fix rows by that CVE (`fixVulnKey`). `vuln=<id>` and the record's entry page still find them
    (`fixVulnKey` route lookup, `fixKeysFor`).
- Parsers: `cve-json5` and `nvd` emit fixes. NVD emits an active `nvd` advisory record for a CVE with a patch git
  link. Kernel URL forms are recognised for CVE records only.
- Migration `advisories/0007_fix_origin.sql` (not applied anywhere yet):
  - columns `origin`, `grade`, `bisected`;
  - an `UPDATE` that grades the stored rows by the loader's rule;
  - a `DELETE` of short-SHA rows;
  - no new index.
- New E2B job `fix-commits-backfill-cve`. Inputs: the kernel CNA's vulns.git snapshot from git.kernel.org and NVD's
  yearly feeds.
  - It never reaches GitHub. Its egress is the API plus those two hosts, and it refuses to start if github.com or
    1.1.1.1 answers.
  - Own state, a daily cap of 300,000 units, and a dry run that now also reports a grade split.

## Testing

- **`make ci` in E2B: all 6 steps pass** (node, lint, no-fetch, typecheck, test, test-workers) on tree `4249e14`.
  The log is `proof/ci-e2b-run4.txt`. Later commits touch only `PROOF.md`, `docs/` and `proof/`.
  - Method, as in #85 and #89: template `ti-loop-runner`, Node 22.23.3, pnpm 10.34.9, Linux x86_64,
    `TI_LOOP_SANDBOX=1`. #85's `Makefile` and `scripts/ci/run.sh` (pr85 `546edfb`) are laid over a fresh HTTPS
    clone of this branch.
  - The app's E2B key from `.env` only creates the sandbox; it never enters it. The sandbox is killed at the end.
  - Results: unit 169 files, 2102 passed and 2 skipped; Workers 64 files, 1177 passed. Among the Workers tests:
    - the new `packages/db/test/fix-origin-migration.workers.test.ts` (AC8: 0007 on a table of #80-style rows);
    - `packages/db/test/schema.workers.test.ts` (Drizzle matches the migrated D1);
    - `apps/api/test/fixes-plan.workers.test.ts` (3, the query plans);
    - `apps/api/test/fixes.workers.test.ts` (8);
    - `apps/mcp/test/{fixes,definitions,skills,tools}.workers.test.ts`.
  - Run 1 (`proof/ci-e2b-run1.txt`, tree `f8c6e44`): 5 steps passed and test-workers **failed 4 of 1176**.
    - Fixed in `8dd29ee`:
      - `schema.workers.test.ts`: Drizzle had listed `origin`, `grade` and `bisected` before `changed_at`.
        `ALTER TABLE` appends columns, so the Drizzle table now lists them last.
      - `definitions.workers.test.ts`: the `mti_find_fixes` description was over the 600-character limit. It is
        now 578.
    - Fixed in `b4a01bb`: the two MCP snapshots. These are listed under the changed expectations below.
  - Run 2 (`proof/ci-e2b-run2.txt`, tree `b4a01bb`): all 6 steps passed. Workers: 63 files, 1176 tests.
  - Run 3 (`proof/ci-e2b-run3.txt`, tree `03fc223`, which added the AC8 test): lint failed on that test's
    formatting; every other step passed, including the new test. Fixed in `4249e14`.
- `pnpm build` on the Mac (Biome, check-no-fetch, `tsc`, vitest): **1 failed | 2101 passed | 2 skipped**.
  - The one failure is `e2b/jobs/src/launch.test.ts > supervise > a real out-of-memory abort …`. It fails the same
    way on `main` on macOS and passes in E2B (Linux).
- New tests in this round:
  - `packages/core/src/fix-commits-grade.test.ts` (13): commit page per host type; no url for an unknown host and
    the row deleted; `.git` kept or dropped per host and idempotent; short SHAs refused and stored ones deleted;
    gold, silver, null and bisected; the two `.git` spellings joining.
  - `packages/parsers/test/osv-linked-cve.test.ts` (3) and `packages/linker/src/fixes-vulnkey.test.ts` (2): the
    vuln-key rule.
  - `apps/api/test/fixes-grade.test.ts` (4): grade parameter and SQL; `toFixItem` grade and bisected; a short SHA,
    a bare-repo url and an unknown host not served; url rebuilt.
  - `apps/mcp/test/fix-format-grade.test.ts` (2).
  - Workers (run in E2B, above): `packages/db/test/fix-origin-migration.workers.test.ts` (AC8: on rows stored the
    #80 way, 0007 sets `origin = 'advisory'`, grades gold, null and bisected by the loader's rule, deletes 7- and
    39-character SHAs, keeps a PR row, and rejects a bad origin, grade or `bisected`);
    `apps/api/test/fixes-plan.workers.test.ts` (each page query reads its sort
    index or the primary key, never a temp sort), and an MCP case that drops items not matching the asked origin
    or grade.
- **Changed expectations in existing tests (each on its own line; owner-approved behaviour changes):**
  - `packages/parsers/test/fixes.test.ts` (#80): an unfoldable short SHA (`other/r aaaaaaa`) is now dropped and
    counted, not kept (defect 3).
  - `packages/parsers/test/fixes.test.ts` (#80): `fixUrl` on an unknown host is now `null`, not the bare repo
    (defect 1).
  - `packages/core/src/fix-commits.test.ts` (#80 built-row test): the row gains `grade: 'gold', bisected: 0`.
  - `apps/api/test/fixes-params.test.ts` (#80 defaults): gains `grade: 'any'`.
  - `apps/mcp/test/fix-format.test.ts` and `apps/mcp/test/fixes.workers.test.ts` (#80 canonical item): gain
    `origin: 'advisory', grade: null, bisected: false`.
  - `packages/core/src/fix-commits.test.ts` (this branch's AC6): four `patch_ref` commits in one repo are now
    `medium`, not `low` (silver is one tier).
  - `e2b/jobs/src/jobs/fix-commits-backfill-cve.test.ts` (this branch): units per row 2+3 instead of 2+4, because
    0007 no longer adds an index.
  - `apps/mcp/test/__snapshots__/tools.workers.test.ts.snap` (tools list): regenerated in E2B with `vitest -u` on
    that one file.
    - The only diff is in `mti_get_entry`'s output schema: `fixCommits` items gain `origin` (enum advisory, cna_git,
      patch_ref), `grade` (gold, silver or null) and `bisected` (boolean).
    - The `mti_find_fixes` entry carries the new description.
    - Tool order is unchanged and nothing was removed.
  - `apps/mcp/test/__snapshots__/skills.workers.test.ts.snap` (server instructions): one line, edited by hand to
    match `instructions.ts`. It now reads "…by date, ecosystem, origin, grade, confidence or ID."
  - No assertion was removed or loosened.
- **Gold precision** (`docs/evidence/fix-sources-cve/gold/`):
  - Population and sample: gold has 120,211 rows (112,225 `cna_git` and 7,986 advisory). Excluded: 4,655 bisected
    rows and 33 PR or short-SHA rows. Simple random sample, n = 60, seed 20261217 (55 kernel, 5 advisory).
  - Two judges: the operator, and a fresh-context agent that saw only the packets. Agreement **60/60**, no
    disagreements.
  - **Precision 60/60 = 100%, 95% Wilson interval 94.0–100%.** The point estimate clears 95%; the lower bound does
    not (that needs 73/73).
  - The kernel commits were read from the commit pages MTI serves (all 55 resolved); no `.patch` or `.diff` page.
- Earlier hand check of the new origins: `cna_git` 100/100 (96.3–100%). `patch_ref` commits were 41/47 in the
  former medium tier and 13/16 in the former low tier; the low tier also held 33/34 PRs.
- **Advisory gold precision** (`docs/evidence/fix-sources-cve/advgold/`). The first sample held only 5 advisory
  rows, so the advisory part was measured on its own.
  - Population: 7,986 advisory gold rows, minus the 5 already judged.
  - Sample: simple random, n = 60, seed 20261218 (`draw_advgold.py`); all 60 are CVEs on github.com.
  - Commits: 60 anonymous shallow `git fetch`es, 2 at a time and 2 s apart. One failed: row 28's SHA is not in its
    repo.
  - Judges: the same two judges. They agree on all 60 rows: 56 Y, 1 P, 2 N, 1 U.
  - Judge 1 was **not blind**: the operator had seen judge 2's counts and its reasons for the 4 non-Y rows before
    judging. The agreement is therefore not an independent measure.
  - **Advisory: 56/59 = 94.9%, 95% Wilson 86.1–98.3%. This is under 95%.** Pooled with the 5 advisory rows of the
    first sample, it is 61/64 = 95.3% (87.1–98.4%).
  - The four non-Y rows have four different causes:
    - a commit without its code (Mattermost);
    - a SHA not in the repo (Terrapin, from 3 records that copy one reference list);
    - the commit that introduced the bug (Strawberry);
    - an OSV alias group: CVE-2021-39216 was keyed to GHSA-4873's commit, while its own advisory names a different
      one.
  - None of the four is tied to an evidence kind.

  | Stratum                    | Measured                   | Precision | 95% Wilson   |
  | -------------------------- | -------------------------- | --------- | ------------ |
  | kernel `cna_git` (112,225) | 55/55 (gold sample)        | 100%      | 93.5–100%    |
  | kernel `cna_git`           | 155/155 (+ earlier 100/100) | 100%      | 97.6–100%    |
  | advisory (7,986)           | 56/59                      | 94.9%     | 86.1–98.3%   |
  | **gold, weighted by size** | 55/55 and 56/59            | **99.7%** | 93.0–99.9%\* |
  | **gold, weighted by size** | 155/155 and 61/64          | **99.7%** | 96.9–99.9%\* |

  \* Each stratum's Wilson bounds are weighted by stratum size. This is conservative, not a joint interval.
  The numbers are in `advgold/precision-advgold.json`.

## Risk

- **Sensitive paths (need the owner; `gloop risk` lists 7):**
  - `packages/db/migrations/advisories/0007_fix_origin.sql`: three columns, an `UPDATE` over every stored row and a
    `DELETE` of short-SHA rows.
  - `apps/api/src/lib/e2b.ts`: egress to `git.kernel.org` and `nvd.nist.gov`, for the new job kind only.
  - `apps/api/src/lib/presign.ts`: the job's state prefix.
  - `apps/api/src/routes/internal-jobs.ts`: the new kind may read `fix_refs` and take `dryRun`.
  - `apps/mcp/src/instructions.ts`, `apps/mcp/src/tools/fix-format.ts`, `apps/mcp/src/tools/mti_find_fixes.ts`: the
    origin and grade inputs and outputs.
- **Shared file:** `biome.json` gains `!docs/evidence`.
- **The migration's `bisected` rule reads `evidence`, which names at most 20 records.** The loader's rule reads every
  record, so a row named by more than 20 records could differ until it is re-derived.
- **Commit pages not seen to load:** ghostscript, sourceforge, freedesktop cgit, gnupg, savannah, drupalcode,
  edugit and lab.louiz refused or failed the 2026-12-17 probe. Their URLs follow each host's page form.
- **Vuln-key change:** some GO or GHSA fix rows move to their CVE key on the next derive. The API now reads
  `fix_refs` before the hot key for `vuln=`, and entry pages read one more small `fix_refs` query. How many records
  move was not measured.
- **Visible change:** entry pages show an active `nvd` advisory row for CVEs with an NVD patch git link, and a
  `cve-list` one for kernel CVEs (about 35,000 + 21,000 when backfilled). Review finding 6; kept as briefed.
- **Dates:** backfilled kernel rows carry NVD dates. The 3-hourly `cve-list` run may rewrite them once with
  cvelistV5 dates. Review finding 7; one rewrite per record, kept.
- **Volume:** about 128,000 `fix_refs` rows at 5 units each, roughly 640,000 units, about 3 days at the daily cap.
- GitHub: no new code path requests a GitHub host; `check-no-fetch` passes.
  - Operator traffic from this machine: the first hand check made 97 shallow fetches and 3 `.patch` page reads
    (recorded against rule 3); the gold round made 5 shallow fetches; the advisory-gold round made 60. No GitHub
    API, `.patch` or `.diff` page was used in either round.
  - Row 45 was checked with 3 reads of `api.osv.dev` (not GitHub).
  - The 2026-12-17 host probe made one request per non-GitHub host.

## How to revert

- Revert the PR. Migration 0007's columns stay; code without this change ignores them. Rows it deleted were
  short-SHA rows that are no longer served.
- To remove the new rows from staging, run a new migration with `DELETE FROM fix_refs WHERE source IN
  ('cve-list','nvd')` and `DELETE FROM fix_commits WHERE origin <> 'advisory'`.
- Stop starting `fix-commits-backfill-cve` and delete `lake/state/fix-commits-backfill-cve/`.

## Open for the owner

1. Approve the sensitive paths. `make ci` passed in E2B (`proof/ci-e2b-run4.txt`).
2. On staging: `pnpm preview --migrate`, deploy, a dry run of `fix-commits-backfill-cve`, then the fill.
3. **Advisory gold: 94.9% (56/59), under the 95% bar.** Proposed cut, not yet made (it needs your call):
   - **Recommended now:** gold = `cna_git` only. Advisory `high` rows get no grade but stay reachable with
     `origin=advisory&minConfidence=high`.
     - Gold shrinks from 120,211 to 112,225 rows (−6.6%) and is measured at 155/155 (97.6–100%).
     - The change is `gradeOf`, the `CASE` in 0007 (not applied anywhere yet, so it can still change), the tests,
       the docs and the MCP description.
   - **To bring advisory rows back later:** add two mechanical guards, then measure on a fresh sample with a new
     seed. This sample must not be re-scored.
     - Guard (a): a CVE taken from an alias group of several CVEs keys a commit only if that CVE's own record names
       the commit. This would have caught row 45.
     - Guard (b): gold needs the commit to be reachable in the stored repo. This would have caught row 28. It costs
       one guarded fetch per row (about 8,000), so it needs your OK.
     - Rows like 12 (a commit without its code) and 37 (the commit that introduced the bug) have no cheap signal.
   - Alternative: keep advisory in gold and state the weighted total (99.7%), with the advisory stratum's own
     94.9% next to it.
4. Non-kernel CVE List patch links are not backfilled (the cvelistV5 archive is on GitHub); they arrive through
   the live `cve-list` run.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
