# Fix commits: what MTI stores and how to use it

MTI stores, for each vulnerability, the open-source commits (and pull requests) that fix it. They come only
from advisory records MTI already ingests: OSV.dev (`osv`) and the GitHub Advisory Database
(`github-advisory-db`). Finding and storing them makes **no request to any GitHub host**.

## Where the rows come from

| Kind        | Taken from                                         | Notes                                |
| ----------- | -------------------------------------------------- | ------------------------------------ |
| `git_range` | a `GIT` range's `fixed` event                      | 40-hex SHAs only                     |
| `ref_fix`   | a `FIX` reference that is a commit link            | GitHub, GitLab (any host), Bitbucket |
| `ref_web`   | a `WEB` reference that is a commit link            |                                      |
| `ref_other` | any other reference type that is a commit link     | `INTRODUCED` links are skipped       |
| `pr`        | a GitHub pull request or GitLab merge request link |                                      |

Each record's links are kept in `fix_refs` (one row per record, repo and ref). The loader derives
`fix_commits` (one row per vulnerability, repo and ref) from every record that names the same commit.
Repos are normalised to one spelling (`https://host/owner/repo`, lower case on github.com, gitlab.com and
bitbucket.org), so the same commit named by two sources joins.

## Confidence

| Confidence | When                                                                                     |
| ---------- | ---------------------------------------------------------------------------------------- |
| `high`     | named by a `GIT` range, or by two or more distinct records                               |
| `medium`   | a single clear `FIX` link, or one record's commits all in one repo and at most 3 of them |
| `low`      | everything else, and every pull request                                                  |

`GET /v1/fixes` returns `medium` and above by default. Treat `low` as a lead to check, not a fix.

## Reading fixes

- `GET /v1/fixes?seenSince=<ISO time>` (signed in): new fix rows, oldest `first_seen` first, paged by `cursor`.
  Other filters: `since`, `ecosystem`, `minConfidence`, `kind` (`commit`, `pr`, `any`), `vuln`, `limit`.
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
   or an equivalent with the same limits: one token, at most 1,000 requests an hour, at most 2 connections,
   stop when 20% of the quota is left, obey `Retry-After`, use ETags.
5. Stop for the rest of the UTC day on any 403 or 429.

## Licences

A fix row holds a repo URL, a SHA or PR number, and the ids of the records that named it: facts plus
attribution, no advisory text and no code. Each row's `evidence[].source` says which source named it.
Anything that republishes fix rows must carry that source's attribution: "GitHub Advisory Database (CC BY 4.0)"
for `github-advisory-db`, and OSV.dev plus the feed for `osv`. The code behind a commit is under its own
project's licence. See `DATA_LICENSES.md`.
