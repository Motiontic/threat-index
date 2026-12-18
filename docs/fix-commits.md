# Fix commits: what MTI stores and how to use it

MTI stores, for each vulnerability, the open-source commits (and pull requests) that fix it. They come only
from records MTI already ingests: OSV.dev (`osv`) and the GitHub Advisory Database (`github-advisory-db`), and,
as a separate origin, the CVE List (`cve-list`) and NVD (`nvd`). Finding and storing them makes **no request to
any GitHub host**.

## Origins

Every row has an `origin`, and its confidence is computed from that origin's evidence only. A CVE source agreeing
with an advisory never raises the advisory row's confidence.

| Origin      | From                                                                                                                                        |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `advisory`  | OSV and GitHub Advisory Database records; `/v1/fixes` returns only these unless asked for an origin or a grade                              |
| `cna_git`   | a CVE record's `affected[].versions[]` with `versionType: "git"` and a `lessThan` commit (the Linux kernel CNA gives one per stable branch) |
| `patch_ref` | a CVE List or NVD reference tagged `patch` that is a git commit or PR link (non-git patch links are ignored)                                |

A commit named by several origins gets the strongest one present (`advisory`, then `cna_git`, then `patch_ref`).
Kernel links (`git.kernel.org/stable/c/<sha>`, `git.kernel.org/linus/<sha>`, cgit `commit/?id=<sha>`) are read
only from the CVE sources. Rows from the CVE sources carry no ecosystem: MTI has no Linux ecosystem, and NVD names
no package. Debian waits for a licence answer, Ubuntu (share-alike) and vendor patches such as MSRC KBs are out of
scope.

## Where the rows come from

| Kind        | Taken from                                         | Notes                                |
| ----------- | -------------------------------------------------- | ------------------------------------ |
| `git_range` | a `GIT` range's `fixed` event                      | 40-hex SHAs only                     |
| `ref_fix`   | a `FIX` reference that is a commit link            | GitHub, GitLab (any host), Bitbucket |
| `ref_web`   | a `WEB` reference that is a commit link            |                                      |
| `ref_other` | any other reference type that is a commit link     | `INTRODUCED` links are skipped       |
| `pr`        | a GitHub pull request or GitLab merge request link |                                      |

Each record's links are kept in `fix_refs` (one row per record, repo and ref). `fix_commits` (one row per
vulnerability, repo and ref) is derived from every record that names the same commit, by `writeRows`
(`packages/db/src/write.ts`) whenever it writes `fix_refs`: the loader's inbox chunks and the collector's in-Worker
steps alike. Until 19 Dec 2026 only the loader derived, so rows from Worker sources (github-repo-advisories and
the incremental osv, github-advisory-db, cve-list and nvd runs) were missing or stale; `scripts/fix-commits-derive.mjs`
derives them again (dry run by default, `--apply` to write; the same derive, run through `wrangler --remote`).
Repos are normalised to one spelling (`https://host/owner/repo`, lower case on github.com, gitlab.com and
bitbucket.org), so the same commit named by two sources joins.

## Confidence

| Origin      | Confidence | When                                                                                          |
| ----------- | ---------- | --------------------------------------------------------------------------------------------- |
| `advisory`  | `high`     | named by a `GIT` range, or by two or more distinct advisory records                           |
| `advisory`  | `medium`   | a single clear `FIX` link, or one record's commits all in one repo and at most 3 of them (\*) |
| `advisory`  | `low`      | everything else, and every pull request                                                       |
| `cna_git`   | `high`     | always (a commit the CNA gives as the end of an affected git range)                           |
| `patch_ref` | `medium`   | every commit (one tier: the one-repo split measured no better, see below)                     |
| `patch_ref` | `low`      | every pull request                                                                            |

(\*) **Repository advisories** (`github-repo-advisories`) are not lifted by the one-repo rule. They have no references list, only free text. A link in the text is
`medium` only when its sentence names it as the fix ("fixed in", "patched by", "resolved by", "Fix:", or a link under
a Fix, Patches, Resolution or Remediation heading), and is then stored as `ref_fix`. A link named as the change
that introduced the bug, its root cause, an earlier or incomplete fix, or another advisory's fix is not stored. Any
other link (a References list, a table row, a deployed revision) is `low`. A bare `#N` is a PR only when its sentence
names it as the fix. Measured on the #105 sample and a blind holdout: `docs/evidence/repo-advisory-fix-precision-2026-12-19/`.

`GET /v1/fixes` returns `advisory` rows of `medium` and above by default. Treat `low` as a lead to check, not a
fix. Measured precision per origin and tier: `docs/evidence/fix-commits-2026-12-17/` (advisory) and
`docs/evidence/fix-sources-cve/` (cna_git 100/100; patch_ref commits 41/47 in the former medium tier and 13/16 in
the former low tier, with intervals that overlap: the split did not separate better from worse, so it is one tier
now).

## Grades

`grade` is the label to filter on when only fixes that hold up are wanted. Commits only; a pull request is never
graded.

| Grade    | Rows                                                                                                                                                                                                                                                          |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `gold`   | `cna_git` commits in the kernel's stable and mainline trees (the kernel CNA names the commit)                                                                                                                                                                 |
| `silver` | `patch_ref` commits (CVE List and NVD patch links), `cna_git` commits outside the kernel's trees (another CNA's git range, not measured on its own), and `advisory` `high` commits that do not rest on an OSS-Fuzz bisection alone; `origin` tells them apart |
| none     | `advisory` `medium` and `low`, bisection-only rows, every pull request                                                                                                                                                                                        |

`bisected: true` marks a row that only OSS-Fuzz records (`OSV-YYYY-N`) name and at least one names by a `GIT`
range: the commit was found by automated bisection, which is often a nearby commit rather than the fix. Such a row
keeps confidence `high` (as #80 shipped it) but is never gold; drop it with `grade=gold` or by its flag.

Gold is claimed only while its measured precision is at least 95%. The measurements (sample, seed, two judges,
interval) are in `docs/evidence/fix-sources-cve/gold/` (all of gold as first defined) and
`docs/evidence/fix-sources-cve/advgold/` (the advisory part alone). On 2026-12-17 the kernel part measured 55/55
(155/155 with an earlier check) and advisory `high` 56/59 (94.9%, under 95%), so advisory rows were moved to silver.

Silver rather than a grade of their own: silver already means "named by a public record, not measured at 95%", and
advisory `high` sits above the patch links measured in that tier, so the label understates it rather than overstating
it. A buyer who wants only one kind filters by `origin`.

An advisory row can become gold again only through two guards and a new measurement:

- **Guard (a), `own_record`:** a record that names at most one CVE names the commit. OSV can list every CVE of a
  release as an alias of every advisory of that release; such a record is keyed to its first CVE, which may not be
  the one the commit fixes. The count comes from `fix_refs.cves`, which is NULL for records stored before migration
  0007 until they are parsed again, and NULL fails. Round 2 of `fix-commits-backfill` parses them again (runbook
  step 6 in `e2b/jobs/src/jobs/fix-commits-backfill.ts`): it reads OSV's bulk zips on GCS, because the stored
  lake records keep no aliases and the raw of the history was never stored. A dry measurement against staging
  (17 Dec 2026) filled 58,565 of the 58,861 NULL rows (296 belong to GHSA records no longer in the zips) and gave
  `own_record = 1` to 46,109 of 46,409 advisory rows, 8,030 of 8,094 silver; a seeded hand sample of 20 found
  each CVE to be that advisory's own record.
- **Guard (b), `reachable`:** the commit was found in the stored repo. NULL (not checked) fails. The collector's
  reachability job sets it (see "Reachability check" below).
- **Then a fresh sample:** of rows passing both guards, random with a recorded seed, judged blind by two judges who
  do not see each other's reasons. Only when its 95% Wilson lower bound is at least 95% may a reviewed PR set
  `ADVISORY_GOLD_CLEARED` in `packages/core/src/fix-commits.ts` (and grade the stored rows to match).

Neither guard column is served by the API yet.

## Reachability check

`apps/collector/src/fix-reach.ts` runs on the collector's hourly cron (`20 * * * *`) and checks advisory `silver`
commits, rows with `own_record = 1` first. One check covers every advisory silver row naming the same repo and
commit. It writes `reachable`, `reach_status`, `reach_method`, `reach_checked_at` and `reach_attempts` (migration
`advisories/0008_fix_reach.sql`) and never a grade.

| `reach_status`   | Meaning                                                                                                        | `reachable` |
| ---------------- | -------------------------------------------------------------------------------------------------------------- | ----------- |
| `default_branch` | GitHub: the commit is in the default branch's history                                                          | 1           |
| `exists`         | another host: its git server sent the commit when asked for it by SHA (no branch is implied)                   | 1           |
| `off_default`    | GitHub: the commit exists, but not on the default branch (another branch, a tag, a fork, or force-pushed away) | 0           |
| `missing`        | the host says the commit is not in the repo (on GitHub also: it shares no history with the default branch)     | 0           |
| `repo_missing`   | GitHub: the repo is gone                                                                                       | 0           |
| `unsupported`    | the host has no git protocol v2 with shallow and filter, so it cannot be asked cheaply                         | NULL        |
| `error`          | timeout, 5xx or a refusing host; tried again after 7 days, 3 times at most                                     | NULL        |

`off_default` is 0 on purpose: one request cannot tell a backport on a release branch from a force-pushed or
fork-only commit, and guard (b) fails closed.

- **GitHub:** `GET /repos/{owner}/{repo}/compare/HEAD...{sha}?per_page=1`, of which only `status` is used; for a
  commit on the default branch the answer holds no commits and no files. At most 256 KB is read: a larger answer
  carries changed files, so it is `off_default`. A 404 is asked once more against the default branch named by
  `GET /repos/{owner}/{repo}`. 409, 410 and 451 (empty, gone, blocked) are `repo_missing`. A 401 (bad token)
  pauses the job. A 429 or a rate-limit 403 stops `api.github.com` for every source until midnight (rule 5) and ends
  the tick; the row waits. Any other 403 is about the repo (blocked, DMCA, private, SSO): it stops nothing, every
  commit of that repo is saved as `error` and never asked again, and the tick goes on. 403s for three different owners' repos with no normal answer between look like the token or
  account being refused: nothing is closed and the job pauses. Any other
  unexpected 4xx is that row's `error`. Every request goes through the GitHub guard (rule 4 below:
  the hourly cap, per-host stops, at most 2 in flight). The job also stops for the hour once the hour has used
  3,000 of the 4,000, takes at most 150 GitHub requests per tick, and stops for good at 8,000 in all (the owner's
  approval; `REACH_GITHUB_TOTAL_CAP`). The running total is `fix_reach_spend` in ti_control.
- **Other hosts:** git protocol v2 over HTTPS, no credentials: `info/refs` for the capabilities, then one
  `git-upload-pack` fetch of the one SHA with `deepen 1` and `filter tree:0`, read only up to its `packfile` line.
  The fetch goes to wherever `info/refs` was served from after redirects. A server that is not protocol v2 is asked
  nothing more: a SHA that is one of its branch or tag tips is `exists`, any other is `unsupported` (as are an
  `info/refs` answering 401, 404 or 410, and an answer that is not a git advertisement). A host answering 403, 418
  or 429 gets no more requests that tick. At most 60 requests per tick, 2,000 in all, every redirect hop counted.
- **Resuming:** the to-do list is the rows themselves (`reach_checked_at` NULL, or a failed check older than 7
  days, at most 3 failures in all), saved every 10 checks. A tick starts no row after 8 minutes, so it always ends
  and saves inside the cron's time. To pause: `UPDATE
  fix_reach_spend SET paused = 1`.
- The loader never writes `reachable` (a derive keeps what the job wrote).

## Commit addresses and repos

`url` always points at the commit (or pull request) page, built by MTI from the repo and the SHA: GitHub,
Bitbucket, GitLab (gitlab.com, every `gitlab.*` host and the self-hosted instances listed in
`packages/core/src/fix-commits.ts`), Gitea and Forgejo, googlesource (`/+/<sha>`), git.kernel.org, and the cgit
or gitweb page of each other host seen in the data (ghostscript, sourceware, qemu, savannah, freedesktop, Apache
gitbox, SourceForge, Qt, w1.fi, libssh, gnupg, thekelleys). A commit on a host with no known commit page is not
stored, so a `url` is never a bare repo link. Some of those hosts refuse automated requests (401, 403, 418 or 429
when probed on 2026-12-17), so their pages were not all loaded to check.

`repo` keeps `.git` where the host needs it to clone (cgit, gitweb, self-hosted git); it is dropped only on hosts
that serve a repo with or without it (GitHub, Bitbucket, GitLab, Gitea, googlesource, git.kernel.org). Only full
40-hex SHAs are stored: a short or truncated SHA that no full SHA of the same record extends is dropped.

An OSV or GitHub Advisory record with no CVE alias but exactly one linked CVE page (nvd.nist.gov, cve.org or
cve.mitre.org) stores its fix rows under that CVE, so they join the CVE's other rows; `vuln=<record id>` and the
record's own page still find them.

## Reading fixes

- `GET /v1/fixes?seenSince=<ISO time>` (signed in): new fix rows, oldest `first_seen` first, paged by `cursor`.
  Other filters: `since`, `ecosystem`, `minConfidence`, `kind` (`commit`, `pr`, `any`), `origin` (`advisory`
  default, `cna_git`, `patch_ref`, `any`), `grade` (`gold`, `silver`, `any` default; a grade without an `origin`
  reads every origin), `vuln`, `limit`. Each item carries its `origin`, its `grade` when it has one, and
  `bisected: true` when it rests on OSS-Fuzz bisection alone.
  **Poll with an overlap:** set `seenSince` to the previous poll's `asOf` minus 10 minutes and drop items you
  already hold by `(vulnKey, repo, sha or pr)`. A row's `first_seen` is stamped just before it is written, so a
  row can become visible a moment after a poll whose `asOf` is later than its `first_seen`.
- `seenSince` finds new rows only. A row whose confidence rises later keeps its `first_seen`, and a removed
  row simply stops being returned; re-read a vulnerability with `vuln=<id>` when you need its current rows.
- `GET /v1/entries/:id` (full answer) and `GET /v1/packages/advisories/:id` carry `fixCommits` (at most 20).
- MCP: `mti_find_fixes`, and `mti_get_entry` shows up to 10 fix commits.

There is no alert for a new fix: poll `seenSince`.

## Rules for anything that reads the code

MTI never fetches the code behind a commit. A consumer that does (Basal, or a later MTI step) must follow
these rules, because a GitHub ban is very hard to lift:

1. Fetch with `git fetch --depth=2 origin <sha>` into a cache kept per repo. Never fetch the same repo and SHA
   twice.
2. At most 2 fetches at a time.
3. Never use the GitHub API, a `.diff` page or a `.patch` page to read a change.
4. Any GitHub API call that cannot be avoided goes through MTI's GitHub guard (`packages/core/src/github-budget.ts`)
   or an equivalent with the same limits: one token, at most 4,000 requests an hour across every GitHub host,
   at most 2 connections, stop every GitHub host when 20% of the token's quota is left, obey `Retry-After`,
   use ETags.
5. Stop the host that answered for the rest of the UTC day on any 429, and on a 403 that is a rate limit:
   `X-RateLimit-Remaining: 0`, a `Retry-After` header, or a body naming a rate limit (secondary or primary). Any
   other 403 (a blocked, DMCA'd or private repo, SSO) fails only that request; never retry it.

## Licences

A fix row holds a repo URL, a SHA or PR number, and the ids of the records that named it: facts plus
attribution, no advisory text and no code. Each row's `evidence[].source` says which source named it.
Anything that republishes fix rows must carry that source's attribution: "GitHub Advisory Database (CC BY 4.0)"
for `github-advisory-db`, OSV.dev plus the feed for `osv`, "Source: CVE Program (cve.org)" for `cve-list`, and the
NVD notice ("This product uses the NVD API but is not endorsed or certified by the NVD.") for `nvd`. The code behind a commit is under its own
project's licence. See `DATA_LICENSES.md`.
