# fix-sources-cve: fix commits from the CVE List (kernel git ranges) and patch-tagged references

Spec written 2026-12-17 against `main` at `1caa4a7` (PR #80, `fix-commits`). Loop `fix-sources-cve`, branch
`feat/fix-sources-cve`. Lane D of the MTI lanes.

## Context

PR #80 stores fix commits only from OSV and reviewed GHSA records. On staging it holds 46,063 rows; 11,916 CVEs
published since 2024 have a medium-or-higher fix (evidence: `docs/evidence/fix-commits-2026-12-17/`). Two large
sources of fix commits are not read:

1. **Linux kernel CVEs.** The kernel CNA publishes every CVE with `affected[].versions[]` entries of
   `versionType: "git"` whose `lessThan` is the fixing commit on each stable branch. Measured 2026-12-17 on the
   kernel CNA's own repo (`git.kernel.org/pub/scm/linux/security/vulns.git`, `cve/published/**`): **21,352 of
   21,352** published kernel CVEs carry at least one such commit, **113,640** commits in total (up to 13 per CVE),
   all in `https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git`. MTI holds none of them today.
2. **References tagged as a patch.** CVE List CNA containers tag references `patch`; NVD tags them `Patch`.
   Published research puts patch-tagged git links at ~98.5% precision and non-git patch links at ~10–13%, so only
   git commit and PR links count. Measured on NVD's yearly feeds (2026-12-17): CVEs published in 2024 with a
   patch-tagged git link 4,902 (3,071 kernel-only, 917 already in `fix_commits`, **914 new**); 2025: 4,008 (1,988
   kernel-only, 957 already held, **1,063 new**).

Part 1 of the lane found that #80's confidence tiers do not separate precision (high 85.3%, medium 87.9%, low
87.9% on a 100-row hand check) and that OSS-Fuzz bisected ranges are the weak part of `high`. That is why new
origins must stay apart: a buyer who asks for MTI's gold rows must never receive rows from a new, separately
measured origin by accident.

## Decisions

- **Origin is a first-class field.** Each `fix_commits` row gets `origin`:
  - `advisory`: named by an OSV or GHSA record (everything #80 stores).
  - `cna_git`: named by a CVE record's CNA container as the `lessThan` commit of a `versionType: "git"` range.
  - `patch_ref`: named by a reference tagged `patch` (CVE List CNA) or `Patch` (NVD) that is a git commit or
    PR link.
- **One row per (vuln, repo, ref), as today; the strongest origin owns it**: `advisory` > `cna_git` >
  `patch_ref`. The row's confidence is computed **only from evidence of its own origin**, with that origin's
  rule. Evidence from the other origins is still listed (so a consumer sees all agreeing sources), but never
  raises the row's confidence. So a row's confidence always means "this origin's rule", and #80's `advisory`
  rows keep exactly their current confidence.
- **Confidence per origin:**

  | Origin | high | medium | low |
  | --- | --- | --- | --- |
  | `advisory` | unchanged from #80 (git_range, or two records) | unchanged | unchanged |
  | `cna_git` | every commit (the CNA states it is the fixing commit) | n/a | n/a |
  | `patch_ref` | never | a commit, when the vuln's `patch_ref` commits number at most 3 and sit in one repo | other commits; every PR |

  `cna_git` is labelled `high` inside its origin; the hand check below measures whether that holds.
- **The API default does not change what callers get.** `GET /v1/fixes` gains `origin`
  (`advisory` | `cna_git` | `patch_ref` | `any`, default **`advisory`**) and each item gains `origin`. A caller
  that never passes `origin` sees exactly #80's rows. Entry answers (`fixCommits`) list every origin with the
  `origin` field, advisory first.
- **No new fix kinds.** The CNA git range reuses kind `git_range` (it is the CVE-5 form of an OSV GIT range); a
  patch-tagged link reuses `ref_fix` (or `pr`). `evidence[].source` (`cve-list` or `nvd`) says where it came from.
  This keeps the `fix_refs.kind` CHECK as it is, so `fix_refs` needs no rebuild.
- **Out of scope:** Debian notes (licence answer pending), Ubuntu (share-alike), vendor patches (MSRC KBs etc. are
  not commits), non-git patch links, git.kernel.org links that are not tagged patch and not in a git range,
  changes to #80's `advisory` rules (the OSS-Fuzz finding goes to the owner as a decision, not a silent change).

## Proposed change

### A. Parsers (pure, no requests)

- `packages/parsers/src/fixes.ts`: new `cveFixesOf(cna)`:
  - For each `affected[]` with a `repo`, each `versions[]` with `versionType === 'git'`, `status === 'affected'`
    and a 40-hex `lessThan`: `{repo, sha: lessThan, kind: 'git_range'}`. `version` (the introducing commit),
    `lessThanOrEqual` and entries without `lessThan` are ignored.
  - For each `references[]` whose `tags` include `patch` (case-insensitive): `matchFixUrl` (with kernel patterns,
    below) gives a commit → `ref_fix`, a PR/MR → `pr`.
  - Same merge, short-SHA folding and `MAX_FIXES` cap as `fixesOf`. A CVE has up to 13 kernel commits, well under it.
  - New URL patterns, used only when `kernel: true` is passed (so OSV extraction is unchanged):
    `git.kernel.org/stable/c/<sha>` → stable repo, `git.kernel.org/linus/<sha>` → torvalds repo,
    `git.kernel.org/pub/scm/<path>.git/commit/?id=<sha>` → that repo.
- `packages/parsers/src/cve-json5.ts`: the `cve-list` AdvisoryRecord is emitted when the record has registry
  packages **or** fixes (today: packages only); it carries `fixes`. A REJECTED record gives no fixes.
- `packages/parsers/src/nvd.ts`: an active CVE whose references include a `Patch`-tagged git link emits an
  `AdvisoryRecord { source: 'nvd', status: 'active', fixes, reviewed: false }` (no `affected`). Rejected records
  are unchanged.
- `ecosystem` for these rows is null: MTI has no `Linux` ecosystem (`canonicalEcosystem`), and NVD records name no
  package. Amended during build.

### B. Core and storage

- `packages/core/src/fix-commits.ts`: `FixOrigin`, `originOf(source, kind)`, per-origin confidence in
  `deriveFixCommits` (rows grouped by (repo, ref); origin = strongest; confidence from own-origin rows only;
  `oneSmallRepo` computed over the same origin's commits). `fixUrl` learns git.kernel.org:
  `https://git.kernel.org/stable/c/<sha>` for the stable repo, `https://git.kernel.org/linus/<sha>` for torvalds,
  `<repo>.git/commit/?id=<sha>` for other git.kernel.org repos. Other hosts unchanged.
- Migration `packages/db/migrations/advisories/0007_fix_origin.sql` (new; 0006 is not edited):

  ```sql
  ALTER TABLE fix_commits ADD COLUMN origin TEXT NOT NULL DEFAULT 'advisory'
    CHECK (origin IN ('advisory','cna_git','patch_ref'));
  -- amended 2026-12-17 (section F): grade and bisected columns, stored rows graded and short SHAs removed.
  ```

  Existing rows become `advisory`, which is what they are. Amended 2026-12-17: no index on origin (review: the
  planner could pick it over the published, first_seen or primary-key index), so the meter cost stays at 3 units.
- Drizzle schema and `table-info.ts`: the column and index.
- `packages/linker/src/fixes.ts`: `FIX_SOURCES` gains `cve-list` and `nvd`.

### C. API and MCP

- `/v1/fixes`: `origin` parameter (default `advisory`), `origin` on each item; `kind` and `minConfidence`
  unchanged. `fixVulnKey` also looks up `cve-list`/`nvd` records.
- Entry and package-record answers: `fixCommits` items carry `origin`; order advisory, cna_git, patch_ref, then
  confidence.
- MCP `mti_find_fixes`: `origin` input (same enum, default `advisory`), `origin` in output; description names the
  CVE List and NVD. `fix-format.ts` accepts the kernel URL forms because it compares with `fixUrl`.

### D. Backfill (one-off E2B job, no GitHub)

New job kind `fix-commits-backfill-cve` (`e2b/jobs/src/jobs/fix-commits-backfill-cve.ts`), same shape as
`fix-commits-backfill`:

- Inputs, both off GitHub: the kernel CNA snapshot
  `https://git.kernel.org/pub/scm/linux/security/vulns.git/snapshot/vulns-master.tar.gz` (files
  `cve/published/*/CVE-*.json`, parsed with `cve-json5`), and NVD's yearly feeds
  `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz` from 2002 to the current year (parsed with
  `nvd`). Non-kernel CVE List records get `patch_ref`/`cna_git` rows from the 3-hourly `cve-list` run going
  forward; a full CVE List backfill would need the cvelistV5 archive from GitHub and is left to the owner.
- Kernel dates (amended during build): vulns.git files carry no `datePublished`/`dateUpdated` (cvelistV5 adds
  them), so the job takes `published`/`lastModified` from the NVD feed it already reads, and skips (counts
  `noDate`) a kernel CVE NVD does not have yet. On 2026-12-16 that was 318 of 21,352.
- NVD feeds are read as a stream, one CVE at a time (`feedItems`); 2024 alone is 295 MB of JSON.
- Sandbox egress: API, `git.kernel.org`, `nvd.nist.gov` only; the job refuses to start when `https://github.com/`
  answers (existing `checkEgress`).
- Same writes, meter estimate, daily cap (300,000 units, its own state at
  `lake/state/fix-commits-backfill-cve/state.json`), resume by `(input, after)`, dry run with `counts.json`
  (records, records with fixes, rows by origin and kind, skips). Expected: ~114,000 kernel rows plus ~10,000 NVD
  rows, so 2–3 days at the cap.

### E. Hand check per new origin (before ship)

Same method as part 1 (`docs/evidence/fix-commits-2026-12-17/README.md`): 100 rows per origin, drawn with a
recorded seed from the rows the new parser code produces on the real upstream files (kernel vulns snapshot;
NVD 2002–2026 feeds), each commit opened with `git fetch --depth=2` and judged against the CVE text.
Precision is reported per origin with a 95% Wilson interval in `docs/evidence/fix-sources-cve/`.

### F. Owner decisions of 2026-12-17 (amendment)

1. **Grades.** `grade` = `gold` for `cna_git` commits and `advisory` `high` commits that do not rest on an OSS-Fuzz
   bisection alone; `silver` for `patch_ref` commits (one tier: every `patch_ref` commit is `medium`, every PR
   `low`); null otherwise. Gold is claimed only at 95% or higher measured precision. `bisected` = 1 when only
   OSS-Fuzz records (`OSV-YYYY-N`) name the row and one does by a GIT range; such a row keeps `high` but is never
   gold. API: `grade` filter (`gold`, `silver`, `any`); a grade without an origin reads every origin. Items carry
   `grade` and `bisected: true`.
2. **Defects found in #80, fixed here.**
   - `fixUrl` builds the commit page on every host seen in the data (GitLab instances, Gitea, googlesource, cgit and
     gitweb hosts) and returns null for an unknown host; such a row is not stored, so a `url` is never a bare repo.
   - `normaliseRepo` drops `.git` only on hosts that serve the repo either way; elsewhere it is kept so the repo
     clones. Two spellings of one repo join in `deriveFixCommits`, keeping the `.git` one.
   - Only full 40-hex SHAs: a short SHA no full SHA of the record extends is dropped (`badSha`); `parseRef`, the
     API and the MCP refuse anything shorter; migration 0007 deletes stored short-SHA rows.
   - A record with no CVE alias but exactly one linked CVE page (NVD, cve.org, MITRE) keys its fix rows by that CVE
     (`fixVulnKey`); the record stays its own vulnerability, and `vuln=<id>` and its entry page still find them.
3. **Proof.** A fresh 60-row random sample of gold (seed recorded), judged by two independent judges, with a 95%
   interval: `docs/evidence/fix-sources-cve/gold/`.

### G. Advisory gold cut (owner decision 2026-12-17, second amendment)

Advisory `high` measured 56/59 = 94.9% (`docs/evidence/fix-sources-cve/advgold/`), under the 95% rule. It supersedes
the advisory half of F.1:

1. `gold` = `cna_git` commits only. `advisory` `high` commits that do not rest on an OSS-Fuzz bisection alone are
   `silver`, beside `patch_ref` commits; `origin` tells them apart. Migration 0007 (not applied anywhere) grades
   stored rows the same way.
2. Two guards, stored per row, both failing closed:
   - (a) `fix_commits.own_record`: a record naming at most one CVE (`fix_refs.cves`, new; NULL for records stored
     before 0007) names the commit.
   - (b) `fix_commits.reachable`: the commit was found in the stored repo (NULL = not checked). The derive keeps the
     stored value. No checker is built here: it needs one guarded GitHub fetch per row and the owner's approval.
3. An advisory row is gold only when both guards pass and `ADVISORY_GOLD_CLEARED` is true. It is false; a reviewed
   PR may set it only with a fresh random sample of guarded rows, judged blind by two judges who never see each
   other's reasons, whose 95% Wilson lower bound is at least 95%.

## Acceptance criteria

1. `cveFixesOf` on fixture `cve-list/cve-kernel.json` (real CVE-2024-14027 from vulns.git: 3 git entries with
   `lessThan`, 1 git entry without, semver blocks) returns exactly 3 `git_range` fixes in the stable repo; the
   introducing commits are absent. (Amended during build: the SPEC first said 4; the real record has 3.)
2. Fixture `cve-list/cve-patch-tags.json`: a `patch`-tagged GitHub commit → `ref_fix`; a `patch`-tagged PR → `pr`; an
   untagged commit link → nothing; a `patch`-tagged non-git link → nothing; a `patch`-tagged
   `git.kernel.org/stable/c/<sha>` → stable repo.
3. `parseCveRecord` emits a `cve-list` AdvisoryRecord with `fixes` and no `affected` for a kernel record; a REJECTED
   record emits none; a record with packages and fixes emits one record with both.
4. `parseNvd`: a CVE with a `Patch`-tagged commit link emits an active `nvd` AdvisoryRecord with that fix; a CVE
   with only non-git patch links emits none; a rejected CVE is unchanged.
5. `fixesOf` (OSV) output is unchanged on every #80 fixture (kernel patterns are off for OSV).
6. `deriveFixCommits`: a commit named by GHSA (`ref_web`) and NVD (`ref_fix`) is one row, origin `advisory`,
   confidence `low` or `medium` by #80's rule over the GHSA row only (not `high` from "two records"); a commit
   named only by a `cve-list` git range is `cna_git`/`high`; a lone NVD patch commit is `patch_ref`/`medium`; four
   NVD patch commits are `patch_ref`/`low`; an NVD patch PR is `patch_ref`/`low`. Rows from #80 fixtures derive
   byte-identical output to `main`.
7. `fixUrl` gives `https://git.kernel.org/stable/c/<sha>` for the stable repo; MCP `cleanFixItem` keeps such an
   item and drops one whose url differs.
8. Migration 0007 applies after 0001–0006 on a fresh local D1 (Workers pool); existing rows read `origin =
   'advisory'`; inserting `origin = 'other'` fails.
9. `/v1/fixes` without `origin` returns only `advisory` rows; `origin=cna_git` only those; `origin=any` all;
   `origin=bogus` → 400 `bad_param`. Items carry `origin`.
10. Backfill-cve: dry run on fixture inputs (5 kernel files in a tarball, 1 trimmed NVD feed) writes only
    `counts.json`; a real run writes the expected `fix_refs`; a second run writes 0; kill-and-resume ends equal;
    refuses to start when github.com answers.
11. No new code path sends a request to a GitHub host; parsers and linker still contain no `fetch(`.
12. Hand check: 100 rows per new origin, seed recorded, precision with interval, in `docs/evidence/fix-sources-cve/`.
13. `pnpm build` clean; existing tests pass unchanged.

## Rules for the implementing agent

Same as #80's: acceptance criteria are `protects / fails_when / no_claim`; real code and tests together; any test,
threshold or gate change reported on its own line; no request to a GitHub host from new code or tests; never
edit an applied migration; no local server or database on the laptop (Workers-pool tests run in a loop sandbox
or Witness).

## Rollback

Revert the PR. Migration 0007's column stays and defaults to `advisory`; the API without this code ignores it.
Rows written by the new sources can be removed with a new migration:
`DELETE FROM fix_refs WHERE source IN ('cve-list','nvd')` followed by a re-derive (or
`DELETE FROM fix_commits WHERE origin <> 'advisory'`). Stop starting `fix-commits-backfill-cve` and delete its
state key.

## Files

| File | Change |
| --- | --- |
| `packages/parsers/src/fixes.ts` | `cveFixesOf`, kernel URL patterns behind an option |
| `packages/parsers/src/cve-json5.ts`, `packages/parsers/src/nvd.ts` | emit fixes |
| `packages/core/src/fix-commits.ts`, `packages/core/src/api.ts`, `packages/core/src/types.ts` | origin, per-origin confidence, kernel URLs |
| `packages/db/migrations/advisories/0007_fix_origin.sql`, `packages/db/src/schema/advisories.ts`, `packages/db/src/table-info.ts` | column + index |
| `packages/linker/src/fixes.ts` | `FIX_SOURCES` |
| `apps/api/src/lib/fixes.ts`, `apps/api/src/routes/fixes.ts` | `origin` param and field |
| `apps/mcp/src/tools/mti_find_fixes.ts`, `apps/mcp/src/tools/fix-format.ts` | `origin` |
| `apps/api/src/lib/e2b.ts`, `apps/api/src/routes/internal-jobs.ts` | new job kind and its egress hosts |
| `e2b/jobs/src/jobs/fix-commits-backfill-cve.ts` (+ test, registry) | new job |
| `fixtures/cve-list/*`, `fixtures/nvd/*` | new fixtures |
| `docs/fix-commits.md`, `DATA_LICENSES.md` | origins, confidence per origin, licences (CVE List: CVE ToU; NVD: public domain notice) |
| `docs/evidence/fix-sources-cve/` | hand-check evidence |

Sensitive paths: migrations, `apps/api/src/lib/e2b.ts` (sandbox egress), `apps/api/src/lib/presign.ts` (the
job's state prefix) and `apps/api/src/routes/internal-jobs.ts` (`fix_refs` read and `dryRun` for the new kind)
need the owner's review.
