# PROOF: staging gaps of 17 Dec (CWE zip, raw GitHub 429, health rule, manual first-load cursor)

Fixes the four gaps the 17 Dec staging evidence found (`docs/evidence/staging-2026-12-17/README.md`, PR #92, open
items 1, 2, 4 and 5). Spec: `SPEC.md`. Branch `fix/staging-gaps-1217`, base `main` `baaf220`.

1. **CWE:** the E2B `file` shape unpacks a `.zip` and loads its one `.xml`. It used to parse the zip bytes.
2. **raw.githubusercontent.com 429:** with a token, raw file reads go to the contents API on api.github.com, which
   is authenticated, budgeted and guarded. Measurements: `docs/evidence/raw-github-429-2026-12-18.md`.
3. **Health rule:** `epss-diff` counts as a load job, so EPSS is `live`. The stale `CARRIED_BY` (Vulnrichment →
   CVE List) is removed.
4. **Manual first load:** ti-api gives a git archive first load with no cursor the commit cursor a scheduled load
   sends.

Nothing was deployed, and nothing was run against staging or production. There are no migrations and no
`wrangler.jsonc` changes.

**Sensitive paths (flag for a human reviewer):**

- `packages/patterns/src/http.ts`: where GitHub requests go and which credential they carry. Raw file URLs now go
  to api.github.com with the token.
- `apps/api/src/routes/internal-jobs.ts`: the signed `/internal/jobs` start route. It now adds a derived cursor to
  `request.json`. The change runs after the signature check.
- `packages/core/src/source-health.ts` and `apps/collector/src/watchdog.ts`: the rule behind `/sources`, `/ops`,
  the homepage count and the watchdog.

## Testing

`pnpm build` (Biome, check-no-fetch, `tsc`, unit tests) passes: 185 files, 2,228 tests. Workers tests are not run
on a laptop (CLAUDE.md). The two new Workers tests run in Witness (`make ci`).

| Gap              | Test                                                                                                                                                                                                                                                                                                                                        | Without the fix                                                                                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1 CWE            | `e2b/jobs/src/jobs.test.ts` "first-load of a zipped file (CWE)": a zip of `fixtures/cwe/cwec-sample.xml` loads `techniques` rows and the manifest; a zip with no single `.xml` fails and writes nothing                                                                                                                                     | Both fail, the first with `cwe: unexpected root element <none>`, the staging error                                                                                                   |
| 1 CWE, real file | One-off check, not committed: `readSingleFile` + the `cwe` parser on today's `cwec_latest.xml.zip` (2,135,873 bytes)                                                                                                                                                                                                                        | `cwec_v5.1.xml`, 19,201,307 bytes, **957 records** (#87 counted 957), 102 ms, 154 MB RSS                                                                                             |
| 2 raw            | `packages/patterns/test/github-guard.test.ts` "raw GitHub files through the contents API": the contents URL, the token and the raw media type; reserved and recorded as `api.github.com`; dropped on a cross-origin redirect; `X-RateLimit-Remaining: 0` fails `github-budget`; no token keeps raw; the URL mapping, including the refusals | The raw URL is sent: the first test fails                                                                                                                                            |
| 2 raw            | `packages/patterns/test/git.test.ts` "changed and added files are downloaded…": every request goes to api.github.com with the token, and file reads use the raw media type                                                                                                                                                                  | It fails (requests to raw.githubusercontent.com)                                                                                                                                     |
| 3 health         | `packages/core/src/source-health.test.ts`: Vulnrichment is `live` on its own completed job while CVE List is `failing`                                                                                                                                                                                                                      | It shows CVE List's `failing`                                                                                                                                                        |
| 3 health         | `packages/db/test/source-health.workers.test.ts` (new, Witness): on D1, a completed `epss-diff` is EPSS's last success and EPSS is `live`; a `fix-commits-backfill-cve` job is ignored                                                                                                                                                      | Before the Workers version, the same SQL was run locally on the control migrations through `node:sqlite`: it failed with `kind IN ('first-load','big-file')` and passed with the fix |
| 4 cursor         | `packages/core/src/git-archive.test.ts`: the archive URL `git.ts` builds maps back to its commit cursor; another repo, a short SHA, a branch, `.zip` and codeload URLs give none                                                                                                                                                            | n/a (new function)                                                                                                                                                                   |
| 4 cursor         | `apps/api/test/internal-jobs.workers.test.ts` "a manual git first load stores the commit cursor of its archive" (Witness): `request.json` has the derived cursor, an explicit cursor is kept, another repo's archive gets none, and `cursors` holds the commit after completion                                                             | No cursor in `request.json` or `cursors`                                                                                                                                             |

The GitHub numbers (raw sends no budget headers; contents API counts 1 per request, 304 included, and reports
what is left; about 1,430 requests in the busiest cycle against 4,000 usable an hour) are in
`docs/evidence/raw-github-429-2026-12-18.md`. They were measured read-only from a laptop with a personal token.

**After deploy, on staging** (not done here: deploys are the owner's):

- The next cycle's CVE List, OpenSSF, PoC-in-GitHub, GitHub Advisory DB and Metasploit runs succeed, with
  `github_budget.requests` rising by about the number of changed files, and no new `github_host_stop` row.
- The stored raw.githubusercontent.com stop no longer matters, because no Worker request goes to that host.
- `GET /v1/sources`: EPSS and Vulnrichment are `live`, so the homepage count rises by 2 (28 → 30 live, if nothing
  else changes).
- CWE: the next weekly run (or `start-job --kind first-load --source cwe --url https://cwe.mitre.org/data/xml/cwec_latest.xml.zip`)
  completes and `SELECT COUNT(*) FROM techniques WHERE framework = 'cwe'` on `ti_world_staging` reads 957.

## Risk

- **GitHub budget.** Raw reads now use the token's 5,000 an hour (about 230 an hour on average, about 1,430 in the
  busiest cycle). `fix-reach` shares that budget and the 4,000-an-hour cap. If both land in one hour, the cap
  refuses the overflow (the step fails `github-budget` and runs again later). That is the guard's designed
  behaviour, not a ban. If the token's remaining count falls below 20%, the guard stops every GitHub host until
  the reset, as it already does.
- **Stops on file reads.** File reads through the contents API keep their own stop key (`api.github.com-contents`,
  `githubStopKeyOf`), so a 429 or secondary limit on a file read stops file reads only; compare and head-SHA calls go
  on. A low remaining budget still stops every key, as they share the token.
- **Metasploit after deploy.** Its stored ETag is raw's; the contents API's ETag is the blob SHA, so the first check
  after deploy reads as changed and runs one extra heavy job (about 11 MB). After that the ETag is stable.
- **Contents API limits.** Files over 100 MB are refused by the contents API (raw serves them). No source reads a
  file that large in a Worker: Worker reads stop at 5 MiB, and bigger files go to E2B, which still uses raw.
- **Range reads.** The contents API ignores `Range`. The version checks that send one (ATT&CK, ATLAS) get a 200
  and `http.ts` reads only the requested length, as it already did for any server that ignores Range.
- **Receipts.** Patterns that record `res.url` now record the contents URL. `git.ts` records its own raw URL as
  before.
- **Health.** Removing `CARRIED_BY` also drops the "through cve-list:" prefix on Vulnrichment's reason. EPSS jobs
  that fail now show EPSS as `failing` (before, they were ignored).
- **Cursor.** A manual first load of an older archive moves the cursor back to that commit. That is correct: the
  data is that snapshot, and the next tick reads the changes after it.
- **CWE.** The zip is read whole into memory (capped at 128 MiB; today 19 MB) in an E2B sandbox, not a Worker.

## How to revert

`git revert <merge commit>`. No migration, binding or stored data depends on it.

- Raw reads go back to raw.githubusercontent.com (and the 429).
- CWE fails again with "unexpected root element".
- EPSS shows `behind` and Vulnrichment shows CVE List's state.
- Manual first loads store no cursor.

Cursors already stored by a manual load stay valid.

## Proposal (not built): clear the Red Hat backlog in one cycle

**Now.** In `packages/patterns/src/changelist.ts`, when the first changed document of a step is over the Worker
size limit (`fetched.big === 0`), the step hands that **one** document to E2B (`big-file`, `url` = the item) and
moves the cursor to it. The Red Hat kernel VEX documents that follow are over the limit too, so each 3-hour cycle
moves one document. 3,097 documents at 8 cycles a day is about 390 days.

**Proposal.** In that branch, hand off the **rest of the window**, as the `heavy` branch a few lines above already
does:

```ts
heavyResult(ctx, pairCursor(newest, s.validator), {
  kind: 'big-file',
  url: cfg.listUrl,
  reason: `${l.ref} is over the size limit`,
});
```

- `newest` is `laterOf(sorted.at(-1), s.newest)`.
- E2B's changelist `big-file` update already reads `(from, target]` from `changes.csv`, up to `MAX_LIST_DOCS` =
  10,000 documents per job, with a 32 MiB per-document limit (#87 R3).
- It writes a partial manifest cursor when it stops short, and ti-api checks that cursor against the window.
- 3,097 documents fit one job, so the backlog clears in one cycle (hours, not a year). The cost is the same one E2B
  sandbox per cycle as now.
- Test: a changelist step whose first item is over the size limit returns a `big-file` on the list URL with the
  window's newest pair as target.
- Ubuntu (OSV list, about 10,000 changes per cycle) needs no change: it already catches up in about 4 cycles.
