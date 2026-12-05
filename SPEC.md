# fix-commits: store the open-source fix commits for each vulnerability

Spec written 2026-12-04 against `main` at `4076b3d`. Loop: `fix-commits`, branch `feat/fix-commits`.

## Context

MTI already reads, every 3 hours, the OSV and GitHub Advisory records that name the commit which fixed a
vulnerability. It throws those links away. Basal (the RL-task platform) needs exactly those links to turn a CVE
into a task: the fix commit, its parent, the repo. Today Basal would have to download OSV itself and
re-derive them. A prototype (`~/tracebox/cyber-poc/scripts/build_fixes.py`, results in its README) found a
fix commit for 11,785 of 19,703 CVEs published since 2024 using only OSV's bulk files and zero GitHub calls.

After this loop: MTI stores fix commits for every OSV and GitHub Advisory record it holds, old and new, and
exposes them on the API and the MCP, so Basal reads fixes from MTI and never downloads OSV on its own.

Who is affected:

- **Basal's cyber-task pipeline**: the main consumer. Asks "high-confidence fixes published after date X, in
  language Y" and polls for new ones.
- **MTI users and agents on the MCP**: an entry now shows where it was fixed in code, not only which version.
- **MTI operations**: one new table pair in `ti_advisories`, one backfill job, and a GitHub request guard.

## Current state (verified 2026-12-04)

| Place | What happens today |
|---|---|
| `packages/parsers/src/osv.ts:205-208` | `affectedOf` keeps ranges with `type` `SEMVER` or `ECOSYSTEM` only. A `type: "GIT"` range (`repo` plus `fixed` commit SHAs) is skipped. |
| `packages/parsers/src/osv.ts:254-263` | `urlOf` walks `references` only to pick one `ADVISORY` url. `FIX`, `WEB` and other references, including `/commit/<sha>` links, are dropped. |
| `packages/linker/src/affected.ts:44` | `SkipReason` already names `git_range`: GIT ranges are known and deliberately not stored. |
| `packages/core/src/types.ts` | `AdvisoryRecord` has no field for fix commits. |
| `packages/db/migrations/advisories/0001_init.sql` | `affected` and `package_advisories` hold fixed **versions** per record, for every year (hot and cold). No commit table. |
| `packages/linker/src/affected.ts:186-217` | Package rows are owned by their record `(source, source_id)`: a changed record re-sends its rows and deletes the ones it no longer has. This is the pattern to copy. |
| `e2b/jobs/src/jobs/affected-backfill.ts` | The precedent for a one-off backfill: R2 state file, per-day write cap, resumable, writes through the API inbox. |
| `packages/linker/src/detect.ts:17` | Hot rule: published 2024+, or KEV, or public exploit, or EPSS >= 0.1. |
| `packages/linker/src/detect.ts:66` | `fix_released` fires when a vuln first gets a fixed version. |
| `packages/core/src/budget.ts` | The budget meter counts D1 writes per UTC day (`budget` table in `ti_control`). It has no GitHub counter. |
| `packages/patterns/src/git.ts`, `packages/patterns/src/http.ts:109-140` | MTI already calls the GitHub API (head SHA with ETag, compare) and raw.githubusercontent.com for its `git` sources, `github-advisory-db` among them. On 403/429 it waits and retries. Nothing caps GitHub requests per hour or stops for the day. |
| `apps/api/src/routes/entries.ts`, `apps/mcp/src/tools/mti_get_entry.ts` | No fix-commit field. No bulk "list fixes" route or tool. |

Sources in scope and their records (`DATA_LICENSES.md`):

| MTI source | Parser | Licence status | Carries GIT ranges | Carries commit links in references | In this loop |
|---|---|---|---|---|---|
| `osv` (PYSEC, GO, RUSTSEC, OSV-Fuzz, other language feeds) | `osv` | `on` | Yes, often (PYSEC, OSS-Fuzz, some GO) | Yes | **Yes** |
| `github-advisory-db` (reviewed GHSA) | `osv-ghsa` | `on`, CC BY 4.0 | Rarely | Yes, mostly typed `WEB` | **Yes** |
| `debian` | `osv-debian` | `ask` | Rarely | Rarely | No (follow-up) |
| `ubuntu` | `osv-ubuntu` | `ask`, CC BY-SA | Rarely | Sometimes | No: share-alike would attach to derived rows |
| `cve-list` | `cve-json5` | `on` | n/a | Yes (`patch` tags) | No (follow-up; different parser) |
| `openssf-malicious-packages` / `MAL-` | `osv-malicious` | `on` | n/a | n/a | No: a malicious package has no fix |

## Proposed change

```
 OSV / GHSA record ──► parseOsv ──► AdvisoryRecord.fixes[]      (parser: A)
                                     │
             linker / backfill ──────┤ fixRefWrites(): upsert + delete per record   (B)
                                     ▼
                     ti_advisories.fix_refs   (one row per record × repo × commit/PR; sandbox-writable)
                                     │  loader, after each chunk that touched fix_refs
                                     ▼
                     ti_advisories.fix_commits (one row per vuln × repo × commit/PR; derived only)
                                     │
             GET /v1/fixes, GET /v1/entries/:id (fixCommits) ──► MCP mti_find_fixes, mti_get_entry   (C)

 one-off: E2B fix-commits-backfill reads OSV bulk zips from GCS (no GitHub) ──► same fix_refs path   (D)
 separate: GitHub request guard in packages/core, applied to every GitHub request MTI makes   (E)
```

Five parts. A, B, C are the core; D needs A and B; E is independent of the rest.

### A. Parser: extract fix references

New pure module `packages/parsers/src/fixes.ts`, called from `parseOsv` when the profile has `fixes: true`.
`OsvProfile` gains `fixes?: boolean`; set it on `OSV_PROFILE` (`osv.ts`) and the `osv-ghsa` profile only.

New type in `packages/core/src/types.ts`:

```ts
export type FixKind = 'git_range' | 'ref_fix' | 'ref_web' | 'ref_other' | 'pr';
export interface FixRef {
  repo: string;        // canonical repo URL, see "Normalisation"
  sha?: string;        // lower-case hex, 7–40 chars; absent for a PR
  pr?: number;         // PR / merge-request number; absent for a commit
  kind: FixKind;       // the strongest evidence in this record for this (repo, sha|pr)
}
// AdvisoryRecord gains:  fixes?: FixRef[]   (absent or empty when none; at most MAX_FIXES = 50)
```

Extraction rules (from the prototype, tightened):

1. **GIT ranges.** For each `affected[].ranges[]` with `type === "GIT"` and a `repo`: every `fixed` event whose
   value is 40 hex characters gives `{repo, sha, kind: 'git_range'}`. `introduced`, `last_affected` and `limit`
   events are ignored: they are not fixes. A `fixed` value that is not 40 hex is skipped and counted.
2. **Reference links.** For each `references[]` entry with an `http(s)` `url`, match in this order:
   - GitHub commit: `github.com/<owner>/<repo>/commit/<sha>` and `github.com/<owner>/<repo>/pull/<n>/commits/<sha>`
   - GitLab commit, any host: `<host>/<namespace…>/<project>/-/commit/<sha>`
   - Bitbucket commit: `bitbucket.org/<owner>/<repo>/commits/<sha>`
   - GitHub PR: `github.com/<owner>/<repo>/pull/<n>` (not followed by `/commits/<sha>`)
   - GitLab merge request, any host: `<host>/<namespace…>/<project>/-/merge_requests/<n>`
   Commit kind: reference `type` `FIX` gives `ref_fix`, `WEB` gives `ref_web`, any other type gives `ref_other`,
   **except `INTRODUCED`, which is skipped** (it names the commit that added the bug). A PR or merge request
   gives `kind: 'pr'`. `<sha>` is 7–40 hex. Anything else (cgit `?id=`, `/commits/<branch>`, compare views) is
   not matched.
3. **Merging inside one record.** One entry per `(repo, sha)` or `(repo, pr)`. When several rules hit the same
   pair, keep the strongest kind: `git_range` > `ref_fix` > `ref_web` > `ref_other`. When a short SHA is a prefix
   of a full SHA in the same repo, keep the full one only.
4. **Caps.** At most `MAX_FIXES = 50` per record, in the order above (GIT ranges first). Overflow is counted.
5. Withdrawn records, `MAL-` records and records the profile does not keep give no fixes.

Normalisation of `repo`:

- Scheme becomes `https`. `git://` and `git+https://` become `https://`. `ssh`/`git@` forms are skipped.
- Host lower-cased, `www.` removed.
- Path: `.git` suffix, trailing `/`, query and fragment removed.
- For `github.com`, `gitlab.com` and `bitbucket.org` the path is lower-cased (they are case-insensitive).
  Other hosts keep the path's case.
- Result: `https://github.com/owner/repo`, `https://gitlab.com/group/sub/project`.
- A URL longer than 300 characters, or with characters outside `[A-Za-z0-9._~/-]` in the path, is skipped.

The record keeps no raw source URL for fixes. The commit URL shown later is built by MTI from `repo` and `sha`
(`<repo>/commit/<sha>` on GitHub, `<repo>/-/commit/<sha>` on GitLab, `<repo>/commits/<sha>` on Bitbucket), so
no source-supplied URL text reaches the API.

### B. Storage, linker, loader

**Migration** `packages/db/migrations/advisories/0006_fix_commits.sql` (new file; nothing existing is edited):

```sql
-- One row per (record, repo, commit or PR) a source record names as a fix. Owned by its record, like `affected`:
-- a changed record re-sends its rows and deletes the ones it no longer has.
CREATE TABLE fix_refs (
  source TEXT NOT NULL, source_id TEXT NOT NULL,
  repo TEXT NOT NULL,                   -- canonical https URL (SPEC "Normalisation")
  ref TEXT NOT NULL,                    -- lower-case hex SHA, or 'pr:<n>'
  vuln_key TEXT NOT NULL,               -- the record's vuln key (CVE, else its own id), as in package_advisories
  kind TEXT NOT NULL CHECK (kind IN ('git_range','ref_fix','ref_web','ref_other','pr')),
  ecosystem TEXT,                       -- canonical ecosystem of the record's first affected package
  published TEXT,
  record_modified TEXT NOT NULL,        -- the record's `modified`; not named `modified` so rows upsert as sent
  PRIMARY KEY (source, source_id, repo, ref)
) WITHOUT ROWID;
CREATE INDEX fix_refs_by_vuln ON fix_refs (vuln_key);

-- One row per (vuln, repo, commit or PR). Derived from fix_refs by the loader only; never written from an inbox.
CREATE TABLE fix_commits (
  vuln_key TEXT NOT NULL, repo TEXT NOT NULL, ref TEXT NOT NULL,
  sha TEXT, pr INTEGER,                 -- exactly one is set
  url TEXT NOT NULL,                    -- built by MTI from repo + sha/pr
  confidence TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
  evidence TEXT NOT NULL,               -- JSON [{source, sourceId, kind}], at most 20, strongest first
  ecosystems TEXT NOT NULL,             -- JSON array of canonical ecosystems, sorted
  published TEXT,                       -- earliest `published` of the records naming it
  first_seen TEXT NOT NULL,             -- when MTI first stored this row; an upsert never changes it
  changed_at TEXT NOT NULL,             -- when the row's content last changed
  PRIMARY KEY (vuln_key, repo, ref),
  CHECK ((sha IS NULL) <> (pr IS NULL))
) WITHOUT ROWID;
CREATE INDEX fix_commits_by_published ON fix_commits (published);
CREATE INDEX fix_commits_by_seen ON fix_commits (first_seen);
```

Why two tables, not the single `fix_commits(vuln_key, repo, sha, url, evidence, confidence, verdict,
checked_at)` from the prototype: every other package table here is owned by its source record
(`affected`, `package_advisories`), which makes updates, withdrawals and re-runs idempotent without
read-modify-write of a merged JSON blob. "Two sources agree" then falls out of a group-by. `verdict` and
`checked_at` belong to the later code-reading step, which checks a commit, not a vuln: it will add
`fix_checks(repo, sha, verdict, checked_at)` so a recompute of `fix_commits` can never wipe a verdict. That
table is **not** created in this loop.

Amended during build (2026-12-04): the writer (`packages/db/src/table-info.ts`) picks its upsert rule from the
column names. A `modified` column would make `fix_refs` "newer wins", which would ignore a re-parse with the same
`modified`; an `updated_at` column would do the same to `fix_commits` and stop `first_seen` being kept. So the
columns are `record_modified` (rule `upsert`) and `changed_at` (rule `keep-first-seen`, which never updates
`first_seen`).

**Confidence**, computed per vuln key over all its `fix_refs` rows, by one pure function
`deriveFixCommits(vulnKey, refs, stored, now)` in `packages/core/src/fix-commits.ts` (core, because the loader
depends only on `core` and `db`):

| Confidence | Rule for a `(repo, ref)` row |
|---|---|
| `high` | A `git_range` names it, or at least 2 distinct records (different `(source, source_id)`) name it. Two reference types inside one record do **not** count as two sources. |
| `medium` | A commit (not a PR) that is not high, and either a `ref_fix` names it, or the vuln's commit links all sit in one repo and number at most 3. |
| `low` | Any other commit (many commits, several repos, no FIX type), and every PR row. |

This differs from the prototype in two places, on purpose: the prototype marked every commit `high` when a
CVE had records from two feeds even if they named different commits, and counted `FIX` + `WEB` in one record
as agreement. Expect fewer `high` rows than its 4,302; the backfill dry run reports the real split.

**Table registry.** Add both tables to `packages/db/src/schema/` (Drizzle) and `packages/db/src/table-info.ts`
with their keys and meter cost: `fix_refs` 2 units a row (row + 1 index), `fix_commits` 3 (row + 2 indexes).
URL helpers (`normaliseRepo`, `fixUrl`) live in `packages/core/src/fix-commits.ts` too, so the parser, loader,
API and MCP share one definition.
Add `fix_refs` to `INBOX_TABLES` (`apps/loader/src/inbox-tables.ts`). **`fix_commits` is not added**: a sandbox
can never write it.

**Linker.** New `packages/linker/src/fixes.ts`, next to `affected.ts`, same shape:

- `fixRefRows(r: AdvisoryRecord): Row[]`: the record's rows. Empty for withdrawn or rejected records.
- `fixRefWrites(r, rows, stored: Row[]): InboxRow[]`: upserts for new or changed rows, deletes for stored keys
  no longer present. **Returns nothing when the stored rows equal the new rows** (same keys, kind, vuln_key,
  ecosystem, published, modified). This, not a `modified` comparison, is what makes a re-run write nothing.
- `link.ts`: for every advisory record from a profile with `fixes: true`, read stored `fix_refs` by
  `(source, source_id)` once per `link()` (as it does for `affected`), and append `fixRefWrites` rows after the
  package rows. `fix_refs` rows count in `packageCost`, and so in `UPDATE_PACKAGE_WRITE_CAP` (first-load.ts).

**Loader: derive `fix_commits`.** In `apps/loader/src/consume.ts`, after `writeRows` succeeds for a chunk that
contained `fix_refs` rows (and was not deferred):

1. Collect the chunk's distinct `vuln_key`s (from upserts and deletes).
2. In groups of at most 50 keys: `SELECT * FROM fix_refs WHERE vuln_key IN (…)` and
   `SELECT vuln_key, repo, ref, first_seen FROM fix_commits WHERE vuln_key IN (…)`.
3. `deriveFixCommits` per key; build upserts (`ON CONFLICT (vuln_key, repo, ref) DO UPDATE` every column except
   `first_seen`) and deletes for stored rows that are gone. Rows whose content is unchanged are not re-sent.
4. Write them with `writeRows` at `steady` priority, so they are metered (`reserveWrites`) and batched.

Concurrent chunks converge: every derive runs after its own `fix_refs` write and reads the current rows.

**Ongoing (3-hour runs).** Nothing else changes: the `osv` changelist run and the `github-advisory-db` git run
already parse every new or changed record; with A and B in place their records carry `fixes` and the linker
writes `fix_refs`. Big-file and first-load runs in E2B use the same linker, so they are covered too.

**Signal: no new alert.** A fix commit appearing does **not** emit a change or an email. Reasons:
`fix_released` already fires when the fixed version appears, which is almost always the same moment; records
are edited often, so per-commit alerts would be noisy against the 95-a-day email cap; and Basal needs a poll,
not an alert. Basal polls `GET /v1/fixes?seenSince=` (part C). `fix_released` and `detect.ts` are unchanged.

### C. API and MCP

**`GET /v1/fixes`** (new, `apps/api/src/routes/fixes.ts`), signed in (`requireUser`), JSON:

| Param | Type | Meaning |
|---|---|---|
| `since` | `YYYY-MM-DD` | rows with `published >= since` |
| `seenSince` | ISO time | rows with `first_seen >= seenSince` (polling for new fixes). Changes the sort to `first_seen`. |
| `ecosystem` | canonical name (`npm`, `PyPI`, `Go`, `Maven`, `crates.io`, …), run through `canonicalEcosystem` | rows whose `ecosystems` contains it |
| `minConfidence` | `high` \| `medium` \| `low` (default `medium`) | at least this confidence |
| `kind` | `commit` \| `pr` \| `any` (default `commit`) | |
| `vuln` | entry id (CVE, GHSA, PYSEC…), resolved with `resolveKey` | one vuln only |
| `limit` | 1–500, default 100 | |
| `cursor` | opaque, from the previous page | keyset on `(published, vuln_key, repo, ref)`, or `(first_seen, …)` with `seenSince` |

Response:

```ts
interface FixesResponse {
  asOf: string;
  items: Array<{
    vulnKey: string; repo: string; sha?: string; pr?: number; url: string;
    confidence: 'high' | 'medium' | 'low';
    ecosystems: string[]; published?: string; firstSeen: string;
    evidence: Array<{ source: string; sourceId: string; kind: FixKind }>;
  }>;
  cursor?: string;
  credits: Credit[];
}
```

Licence display: an evidence item whose source's display mode is `hidden` is removed (`displayFor`, as in
`entries.ts`). A row left with no visible evidence is not returned. `credits` are `creditsFor` the sources in
the page. Bad params give `400 {error:'bad_param', param}`.

**`GET /v1/entries/:id`**: the `full` body (`EntryFull` in `packages/core/src/api.ts`) gains
`fixCommits: FixItem[]` (same item shape, at most 20, `high` first, then `medium`, then `low`), with the same
licence filtering. The `preview` body is unchanged. `GET /v1/packages/advisories/:id` gains the same field
for ids MTI holds only as package records (cold entries).

**MCP** (`apps/mcp`):

- Add `read('GET', '/v1/fixes')` to `MCP_ROUTES` (`apps/api/src/lib/mcp-routes.ts`).
- New tool `mti_find_fixes` (`apps/mcp/src/tools/mti_find_fixes.ts`): inputs `since`, `seenSince`, `ecosystem`,
  `minConfidence`, `vuln`, `limit` (max 100), `cursor`; calls `/v1/fixes` through `callApi`. Fixed description
  text, no instructions to the model. Every string goes through `clean()`; `repo` and `url` must match the
  canonical forms above or the item is dropped.
- `mti_get_entry` shows `fixCommits` (at most 10) in both its full and package-fallback answers.
- Add the tool to the tool list, `instructions.ts` and the skills bundle as other tools are.

### D. Backfill existing records (one-off E2B job)

New job `e2b/jobs/src/jobs/fix-commits-backfill.ts`, kind `fix-commits-backfill`, started with
`POST /internal/jobs { kind: 'fix-commits-backfill', reason, dryRun?: boolean }` (route accepts the new kind).

**Input: OSV bulk zips from Google Cloud Storage, never GitHub.** For each ecosystem in `LANGUAGE_ECOSYSTEMS`:
`https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`. These hold the OSV records **and** the
GHSA records for the same ecosystem, so no github.com request is needed. Records are routed to an MTI source
exactly as the live parsers would: `GHSA-*` with `database_specific.github_reviewed === true` goes to
`github-advisory-db` (parser `osv-ghsa`); other ids the `osv` profile keeps go to `osv`; everything else is
dropped. A source with `canIngest` false is skipped. The sandbox network allows only that GCS host and the MTI
API; the job checks that `https://github.com/` and `https://1.1.1.1/` are unreachable before it starts
(extend `checkEgress`), and fails if either answers.

The lake (`lake/records/`) is not used: it holds parsed records from before `fixes` existed.

**Order: hot set first.** After parsing, the job pages the keys of `vulns` (D1 holds only the hot set) through
the API, as `sandboxLinkDeps` does. Pass 1 sends records whose `vuln_key` is in that set or whose `published`
is 2024-01-01 or later. Pass 2 sends the rest.

**Writes.** For each record: `fixRefRows`, then `fixRefWrites` against the stored rows (read through the API
in groups, like first-load), then `writeInboxChunks` at `steady` priority. The loader derives `fix_commits` as
in B. Own daily cap `DAILY_WRITE_CAP = 300_000` meter units, separate from affected-backfill's, plus a 40-minute
run budget. Estimate (to confirm in the dry run): ~60,000–120,000 `fix_refs` rows and ~50,000–90,000
`fix_commits` rows, so 1–2 days.

**Idempotency.** Every write is an upsert or delete keyed by primary key. `fixRefWrites` sends nothing for a
record whose stored rows already match, so a second full run writes ~0 `fix_refs` rows and the loader derives
nothing. A record that changed since the last run is corrected, not duplicated.

**Resume.** State in R2 at `lake/state/fix-commits-backfill/state.json`, checked by hand like
`affected-backfill`'s `parseState`:
`{ v: 1, day, writesToday, pass: 'hot' | 'rest' | 'done', ecosystems: { [eco]: { after: string | null, done, records, refs, writes } } }`.
Records are processed in `(ecosystem, id)` order; `after` is the last id whose chunks were queued. The state is
written after each chunk is queued. A failed run is re-started with the same command and continues from
`after`; if it failed after logging `state written` but before queueing, set `after` back to the logged `from`
(same runbook as affected-backfill). A second start on the same UTC day only uses the rest of that day's cap.

**Progress.** Each run writes `jobs/<id>/counts.json`:
`{ records, recordsWithFixes, refsByKind, skipped: { introducedRef, badSha, badRepo, overCap }, byEcosystem,
pass, writes, writesToday, remainingEstimate }`. A dry run (`dryRun: true`) parses and counts, reads stored
rows, and writes nothing except `counts.json`; it also writes the would-be confidence split
(`{high, medium, low, prOnly}`) for CVEs published since 2024, to compare with the prototype's numbers. After
the fill: `SELECT confidence, COUNT(*) FROM fix_commits GROUP BY confidence` on staging.

Runbook goes in the job's header comment, as affected-backfill's does.

### E. GitHub request guard (hard rule)

This loop **adds zero GitHub requests**: A, B and D read only data MTI already downloads or OSV's GCS
files. E makes the rule enforceable for everything MTI already sends to GitHub and for anything added later.

- New migration `packages/db/migrations/control/0003_github_budget.sql`:

  ```sql
  CREATE TABLE github_budget (
    hour TEXT PRIMARY KEY,                -- UTC 'YYYY-MM-DDTHH'
    requests INTEGER NOT NULL DEFAULT 0,
    rate_remaining INTEGER, rate_limit INTEGER  -- last X-RateLimit-* seen
  ) WITHOUT ROWID;
  CREATE TABLE github_stop (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    until TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL
  );
  ```

- New `packages/core/src/github-budget.ts`, beside `budget.ts`:
  `GITHUB_HOURLY_CAP = 1000`, `GITHUB_MAX_IN_FLIGHT = 2`, `GITHUB_STOP_AT_REMAINING = 0.2`.
  - `reserveGithub(db, now)`: refuses while `github_stop.until > now`; otherwise one atomic
    `UPDATE … WHERE requests + 1 <= 1000`. Refused = the request is not sent.
  - `recordGithubResponse(db, status, headers, now)`: stores `X-RateLimit-Remaining/Limit`.
    Remaining below 20% of the limit: stop until `X-RateLimit-Reset`. Status 403 or 429, or a body/header
    naming a secondary rate limit: stop until the next UTC midnight (not a retry). `Retry-After` larger than
    that wins.
- `packages/patterns/src/http.ts`: for hosts `api.github.com`, `github.com`, `raw.githubusercontent.com` and
  `codeload.github.com`: call `reserveGithub` before sending, `recordGithubResponse` after, keep at most 2 in
  flight per process, always send the stored ETag when there is one, and **do not** use
  `withRateLimitRetry` for these hosts. A refused or stopped request fails the step with reason `github-budget`;
  the source resumes on its next cadence. One token only: the existing `github` credential.
- `/ops` and the watchdog show today's GitHub requests and any active stop.
- `scripts/check-no-fetch.mjs`: add `packages/parsers/src` and `packages/linker/src` with no allowed files, so
  the extraction code can never make a request.

**Rules for anything that reads the code later** (Basal, or a future MTI step; written into
`docs/fix-commits.md`, not built here): fetch with `git fetch --depth=2 origin <sha>` into a cache kept per
repo, never twice for the same repo and SHA; at most 2 fetches at a time; never use the GitHub API to read a
diff or `.patch` page; any API call goes through the guard above or an equivalent with the same limits; stop
for the day on any 403/429.

## Licensing

| Source of a fix row | Licence | What MTI must do |
|---|---|---|
| `github-advisory-db` (GHSA) | CC BY 4.0 | Credit "GitHub Advisory Database (CC BY 4.0)" wherever the row is shown; the existing `credit` on the source does this via `creditsFor`. |
| `osv`: PYSEC, GO, OSV-Fuzz and other feeds under CC BY 4.0 | CC BY 4.0 | Credit OSV.dev and the feed; existing source credit. |
| `osv`: RUSTSEC, HSEC and other CC0 feeds | CC0 | Nothing required; credit kept anyway. |
| Ubuntu (CC BY-SA), Chainguard/Wolfi (CC BY-NC-ND) | | Not in scope; their records give no fix rows. |

A fix row holds a repo URL, a SHA and the ids of the records that named it: facts plus attribution, no
advisory text and no code. The code behind a commit is under its own project's licence; MTI never fetches or
stores it. Basal datasets that republish fix rows must carry the CC BY 4.0 attribution of the evidence sources
(the `evidence[].source` of each row says which). Add a short "Fix commits" note to `DATA_LICENSES.md`.

## Acceptance criteria

1. `parseOsv` on fixture `osv-git-range.json` (PYSEC record with a `GIT` range: 2 `fixed` SHAs, 1 `introduced`
   SHA, `last_affected`) returns exactly 2 `fixes`, both `kind: 'git_range'`, repo normalised; the introduced
   SHA is absent; `affected` output is byte-identical to today's.
2. Fixture `ghsa-fix-refs.json` (GHSA with `WEB` commit link, `FIX` commit link to the same SHA with
   `.git`/upper-case/`#L10` noise, a PR link, an `INTRODUCED` commit link, a GitLab commit, a Bitbucket commit,
   a `/commits/main` link) returns: 1 GitHub commit with `kind: 'ref_fix'`, 1 GitLab, 1 Bitbucket, 1 PR; no
   `INTRODUCED` commit; no `/commits/main` entry.
3. A record with 60 commit links returns 50 fixes; a withdrawn record and a `MAL-` record return none; the
   `osv-debian` and `osv-ubuntu` profiles return none.
4. `deriveFixCommits` gives `high` for a `git_range` row; `high` for a SHA named by `GHSA-x` and `PYSEC-y`; **not**
   `high` for a SHA named by `FIX` and `WEB` in one record; `medium` for a lone `ref_fix`; `medium` for 3
   `ref_web` commits in one repo; `low` for 4 commits; `low` for every PR.
5. `fixRefWrites` returns `[]` when stored rows equal new rows; returns deletes for removed refs; returns
   deletes only (no upserts) for a record that became withdrawn.
6. Migration `0006_fix_commits.sql` applies cleanly after 0001–0005 on a fresh local D1 (Workers test pool);
   inserting a `fix_refs` row with `kind = 'other'` fails the CHECK.
7. An inbox chunk with a `fix_commits` row is rejected by the loader (table not in `INBOX_TABLES`).
8. Loader test: a chunk with `fix_refs` for 2 vuln keys produces the right `fix_commits` rows; re-applying the
   same chunk changes no row and keeps `first_seen`; a chunk that deletes a vuln's last ref removes its
   `fix_commits` rows. Every write is counted in `budget.d1_writes`.
9. `GET /v1/fixes?since=2024-01-01&ecosystem=PyPI&minConfidence=high` returns only rows matching all three,
   sorted by `(published, vuln_key, repo, ref)`; following `cursor` to the end returns every matching row once.
   Signed-out returns 401. A hidden source's evidence never appears; a row with only hidden evidence is absent.
10. `GET /v1/entries/CVE-…` (signed in) includes `fixCommits`; the preview body does not.
11. MCP `mti_find_fixes` returns the same items as the route for the same params; a forged `repo` value such as
    `javascript:` or a non-canonical URL in an API response is dropped by the tool.
12. Backfill dry run on a sample of 3 ecosystem zips (fixtures, ~2,000 records) writes only `counts.json`; a real
    run on the same sample writes the expected rows; a second real run writes 0 `fix_refs` rows; killing a run
    after its first chunk and restarting it ends with the same table contents as an uninterrupted run.
13. Backfill refuses to start when `https://github.com/` is reachable from the sandbox.
14. GitHub guard: the 1,001st reservation in an hour is refused; a 403 response sets a stop until next UTC
    midnight and the next GitHub request is not sent; `X-RateLimit-Remaining: 900` of `5000` sets a stop until
    reset; a third concurrent request waits; a 304 with ETag is counted once and not retried.
15. `pnpm lint` fails if `fetch(` is added under `packages/parsers/src` or `packages/linker/src`.
16. Across the whole loop, no new code path sends a request to a GitHub host except through the guard
    (reviewer checks `grep -rn "github.com\|githubusercontent" --include=*.ts` in the diff).
17. Staging, after the backfill: `fix_commits` has rows for at least 9,000 CVEs published since 2024 at
    `medium` or higher (the prototype found 11,442; some loss is expected from the stricter `high` rule and
    from GHSA records MTI drops as unreviewed). If below 9,000, the dry-run counts explain the gap before ship.
18. Each test in the testing plan states its card: `protects=…; fails_when=…; no_claim=…`.
19. `pnpm build` is clean; existing parser, linker, loader, API and MCP tests pass unchanged.

## Testing plan

| Layer | What | Count |
|---|---|---|
| Unit (`pnpm build`) | `fixes.ts` extraction: GIT range, each URL pattern, INTRODUCED skip, normalisation table (12 URL cases), short/full SHA merge, cap, withdrawn, profiles off | +14 |
| Unit | `deriveFixCommits` confidence table (AC 4), evidence cap 20, `published` = earliest | +8 |
| Unit | `fixRefWrites` (AC 5) | +4 |
| Unit | `github-budget.ts` with a fake D1 (AC 14) | +6 |
| Unit | Backfill: record routing (GHSA reviewed / unreviewed / PYSEC / MAL), state parse, resume from `after` | +6 |
| Workers pool (sandbox/CI) | Migration applies; CHECK constraints; loader derive (AC 6–8) | +5 |
| Workers pool | `/v1/fixes` filters, cursor, licence hiding, 401; entry `fixCommits` (AC 9–10) | +7 |
| Workers pool | MCP tool round trip and URL dropping (AC 11) | +3 |
| E2B job test | Backfill on fixture zips: dry run, real run, re-run, kill-and-resume, egress check (AC 12–13) | +5 |
| Staging | Dry run on real OSV zips, then fill; AC 17 query | manual, recorded in PROOF.md |

Fixtures go in `fixtures/osv/` (records trimmed from real OSV data, ids kept).

## Rules for the implementing agent

1. Acceptance criteria are the `protects / fails_when / no_claim` profile of each test: the observable it
   protects, the wrong result it rejects, and what green does not prove. Never "make the tests pass".
2. Real code and real tests land in the same change; a placeholder, a stub assertion or a test deferred to a
   follow-up is not done.
3. Any change to a test, validator, CI step, timeout, tolerance, threshold, snapshot or suppression pragma is
   reported on its own line in your summary with its justification, before any other result.
4. A reported command names the command and its observed result (exit status, counts, the failing line); a
   command you did not run is not reported, and stderr is never silenced in a command you cite.
5. Your report is a claim until the parent re-executes it: say what you verified, what you reused, and what
   you could not check.
6. No request to any GitHub host from new code, tests included. Fixtures are files in the repo.
7. Never edit an applied migration. Never run `wrangler dev` or a local database on the laptop (CLAUDE.md).

## Order of work

```
A parser ──► B storage + linker + loader ──┬─► C API + MCP
                                           └─► D backfill job ──► (staging dry run, then fill)
E GitHub guard (independent; can land first or last)
```

A before B because B's rows are built from `AdvisoryRecord.fixes`. C and D both need B's tables. D's real run
waits for B to be deployed to staging, so ongoing runs and the backfill share one write path. E touches the
shared HTTP layer every git source uses, so it gets its own review even inside this loop.

## Rollback

- A–C: revert the PR. The two new tables stay (migrations are never reverted) and are ignored; drop them with
  a new migration only if they must go.
- D: stop starting the job; delete `lake/state/fix-commits-backfill/`. Rows it wrote are correct data and can
  stay. To clear them: `DELETE FROM fix_refs; DELETE FROM fix_commits;` in a new migration.
- E: revert the `http.ts` change to return to today's retry behaviour. A stuck stop clears by deleting the
  `github_stop` row.

## Effort

| Part | Human | CC + gstack |
|---|---|---|
| A parser + fixtures + tests | 1 day | ~1 h |
| B migration, schema, linker, loader derive + tests | 1.5 days | ~2 h |
| C route, entry field, MCP tool + tests | 1 day | ~1.5 h |
| D backfill job + tests + runbook | 1.5 days | ~2 h |
| E GitHub guard + tests | 1 day | ~1.5 h |
| Staging dry run, fill, PROOF.md | 0.5 day | ~1 h plus 1–2 days of wall-clock cap |

## Files

| File | Change |
|---|---|
| `packages/core/src/types.ts` | `FixKind`, `FixRef`, `AdvisoryRecord.fixes` |
| `packages/parsers/src/fixes.ts` | New: extraction and normalisation |
| `packages/parsers/src/osv.ts:17-22, 329-390, 397-401` | `OsvProfile.fixes`; call extraction; set on `OSV_PROFILE` |
| `packages/parsers/src/osv-ghsa.ts` | `fixes: true` |
| `packages/db/migrations/advisories/0006_fix_commits.sql` | New |
| `packages/db/migrations/control/0003_github_budget.sql` | New |
| `packages/db/src/schema/*`, `packages/db/src/table-info.ts` | Register `fix_refs`, `fix_commits`, `github_budget`, `github_stop` |
| `packages/linker/src/fixes.ts` | New: `fixRefRows`, `fixRefWrites` |
| `packages/core/src/fix-commits.ts` | New: `normaliseRepo`, `fixUrl`, `deriveFixCommits` |
| `apps/loader/src/fix-commits.ts` | New: derive after a chunk |
| `packages/linker/src/link.ts:~426-460` | Read stored `fix_refs`; emit writes |
| `packages/linker/src/affected.ts:220` | `packageCost` counts `fix_refs` |
| `apps/loader/src/inbox-tables.ts` | Add `fix_refs` |
| `apps/loader/src/consume.ts` | Derive `fix_commits` after a chunk |
| `apps/api/src/routes/fixes.ts`, `apps/api/src/index.ts` | New route |
| `apps/api/src/routes/entries.ts`, `apps/api/src/routes/packages.ts` | `fixCommits` |
| `apps/api/src/lib/mcp-routes.ts` | `read('GET', '/v1/fixes')` |
| `apps/api/src/routes/internal-jobs.ts` | Accept `fix-commits-backfill` |
| `packages/core/src/api.ts` | `FixItem`, `FixesResponse`, `EntryFull.fixCommits` |
| `apps/mcp/src/tools/mti_find_fixes.ts`, `tools/index.ts`, `tools/mti_get_entry.ts`, `instructions.ts` | New tool; entry field |
| `e2b/jobs/src/jobs/fix-commits-backfill.ts` (+ test), `e2b/jobs/src/lib/egress.ts` | New job; GitHub egress check |
| `packages/core/src/github-budget.ts` (+ test) | New guard |
| `packages/patterns/src/http.ts` | Guard GitHub hosts; no retry on 403/429 for them |
| `scripts/check-no-fetch.mjs` | Parsers and linker: no `fetch(` |
| `fixtures/osv/*.json`, `fixtures/osv-zips/*` | New fixtures |
| `DATA_LICENSES.md`, `docs/fix-commits.md` | Licence note; consumer rules |

## Out of scope

- Reading, cloning or diffing any fix commit, and the `fix_checks` verdict table (next step, Basal side or a
  later MTI loop).
- Fix links from Debian, Ubuntu, CVE List V5 (`patch` references), NVD or cgit/kernel.org URLs.
- Introducing commits (`introduced` events, `INTRODUCED` references), and `base_commit`.
- A new alert or email kind for fix commits; changes to `fix_released`.
- Web UI for fix commits (the API and MCP only).
- Moving E2B's existing github.com archive downloads (first-load of git sources) under the guard: they run in
  a sandbox without the control DB; listed as a follow-up.

## Open questions for review

1. Part E changes how every existing `git` source reacts to a GitHub 403/429 (stop for the day instead of
   wait-and-retry). Keep it in this loop, or ship it as its own loop first?
2. AC 17's floor of 9,000 CVEs at medium or higher: right bar, or should the stricter `high` rule be loosened
   to match the prototype?
