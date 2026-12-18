# SPEC: repository advisories from agent-tool repos, with their fix commits

Steps 2 to 5 of dispatch task_47e1a62812e5. Builds on PR #98 (step 1) and its rule for CVE-keyed entries. Owner's scope: advisories published 2024 or
later.

## Goal

The agentic bench has 120 bugs known only as a GitHub repository security advisory, and most of them are not in the
reviewed advisory database. MTI should hold them as GHSA-keyed entries, with the fix commit the bench expects where
the advisory names it.

## Behaviour

1. **GHSA-only entries (step 2).** A GHSA-only advisory is an entry keyed by its GHSA id. When a CVE appears later,
   it merges into the CVE entry, and the GHSA id stays as an alias. `/v1/entries/<GHSA>` and search find it either
   way. This already holds on `main`; it is checked, not changed.
2. **New source `github-repo-advisories` (step 3).**
   - Reads the published repository advisories of a watchlist of agent-tool repos: the bench's `repo_list`, which
     includes ARI-42.
   - Uses the GitHub REST API through the guard with the token, never HTML.
   - Each repo is read oldest update first with GitHub's `after` cursor. Every new or updated advisory is handed on
     exactly once, ten repos a step.
   - A repo that answers 404, 410 or 451 is skipped. Advisories published before 2024 are not handed on.
   - Licence `ask`, like the other GitHub sources beyond the advisory database. An entry's credit names the
     repositories that published its advisories.
3. **Entries.**
   - An advisory with no CVE becomes a `ghsa` vuln record.
   - Every advisory becomes an advisory row (source `github-repo-advisories`, not reviewed), and it makes its entry hot
     by its own 2024+ date, as reviewed advisories do after PR #98.
4. **Fix commits (step 4).**
   - From the description: a full commit URL of any repo (`ref_web`), a PR or MR URL (`pr`), and own-repo `#N` or
     `owner/repo#N` refs.
   - An own-repo ref is read once with `GET /pulls/{n}` and kept only if it was merged. It then gives its merge commit
     (`ref_other`) and the PR.
   - No PR is read for an advisory that already names a full commit of its own repo. At most 3 PR reads per advisory
     and 10 per step.
   - Rows are graded by the existing `own_record` (one CVE at most) and reachability (`fix-reach`) rules.
     `github-repo-advisories` joins `FIX_SOURCES`.
   - Copies of one GHSA in several sources (`github-advisory-db`, `github-repo-advisories`, OSV) count as one record
     for confidence (`recordIdentity`), so a single maintainer text never makes a commit high or silver.
5. **Unreviewed advisories (step 5).** Measured and not loaded; see the evidence file.

## Out of scope

- Short commit SHAs in descriptions: one bench hit depends on one.
- Loading unreviewed advisories.
- Watchlist editing in the UI.

## Done when

- The new source finds all 120 of the bench's GHSA-only bugs.
- The bench bugs with their exact fix commit rise from 28 to at least 140.
- `pnpm build` passes.
