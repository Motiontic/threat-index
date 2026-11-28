# check-answers: package checks give the right priority, upgrade and link

## Why

A test of `mti_check_packages` on staging, with five common packages, gave three wrong answers and a dead link
on most older matches.

| Package | What MTI answered | What is true | Cause |
| --- | --- | --- | --- |
| `npm event-stream 3.3.6` | `plan`; link `/e/GHSA-mh6f-8j2x-4483` is a 404; `mti_get_entry` says "No MTI record" | The 2018 backdoor. GitHub's reviewed advisory GHSA-mh6f-8j2x-4483 carries **CWE-506** (Embedded Malicious Code). It should be `fix_now`. | `isMaliciousRow` (`apps/api/src/lib/packages-match.ts`) only knows the OpenSSF source, `MAL-` ids and vuln kind `mal`. `package_advisories` stores no CWE, and the GHSA record is from 2018, so it is not in the hot set and has no `vulns` row. |
| `npm zod 3.23.8` | `plan`, upgrade to `4.6.6` (a major version), title `CVE-2023-54404 (rejected)`, no description | cve.org rejected CVE-2023-54404 on 28 Oct 2026 ("expected validator behavior rather than a defect"). GitHub's advisory GHSA-mrhx-c7xc-m3w5 (updated 23 Oct, before the rejection) is still active. | The check never reads the rejection. It is stored: `ti_advisories.advisories` has `(source 'cve-list', source_id 'CVE-2023-54404', status 'rejected')`. |
| `npm lodash 4.17.20` | no upgrade: "4.18.0 is listed as affected too" | 4.18.0 is affected by CVE-2026-2950 (GHSA-f23m-r3pf-42rh: introduced 4.17.23, fixed 4.18.1). The right answer is **4.18.1**. | `pickUpgrade` gives up when its candidate is covered by another row, instead of stepping up to that row's fix. The note doesn't say which record. |
| Every match without a `vulns` row (for example lodash's CVE-2021-23337, CVE-2020-28500, CVE-2019-10744) | link `/e/<id>`, which is a 404 | MTI has no entry page for cold records (pre-2024, not exploited). | `apps/mcp/src/tools/check-format.ts` builds `mtiLink(env, 'entry', id)` for every match and ignores the API's `url`. The MCP answer also drops the API's `summary`, so a match with no `title` has no description. |

## What to build

1. **Malicious records from CWE-506.**
   - Add `malicious INTEGER NOT NULL DEFAULT 0` to `package_advisories` in a new migration
     `packages/db/migrations/advisories/0004_package_malicious.sql`. Don't edit applied migrations.
   - `AdvisoryRecord` gets an optional `malicious?: boolean`. The OSV parsers set it to true when the record's
     CWEs (the existing `cweOf`) include `CWE-506`, when the id starts with `MAL-`, or when the source is the
     OpenSSF malicious-packages source. Only CWE-506: don't add other CWEs.
   - The linker's package rows (`packages/linker/src/affected.ts`) and the loader write it. A stored row whose
     only difference is the flag counts as changed.
   - `AFFECTED_SQL` selects `p.malicious`, and `isMaliciousRow` is also true when `r.malicious === 1`. Then the
     existing rules give `fix_now` and the `malicious` signal.
   - When any match is malicious and an upgrade is suggested (event-stream's advisory names 4.0.0), the note
     also says to treat machines that installed the checked version as exposed. When there is no fix, the
     existing `NOTE.malicious` stays.
2. **A one-off pass that sets the flag on records already loaded.** In `e2b/jobs/src/jobs/affected-backfill.ts`,
   add an optional request field `only: 'malicious'` with an optional `sources` list (default: every package
   source). In this mode the job reads the named sources' lake parts as usual but sends **only** records whose
   parsed advisory is malicious, through the normal load path. It keeps its own resumable state at
   `lake/state/affected-backfill/malicious.json` and never touches the main `state.json`. It counts its writes
   against the same daily cap. `start-job` (`e2b/jobs/src/start-job.ts`) and the API's job request validation
   accept the new fields. Log how many records it sent per source.
3. **No dead links, and a description for every match.**
   - The API's `CheckMatch` gets `hasEntry: boolean` (true when a `vulns` row exists for the key, the same
     test that chooses `/e/` today).
   - In the MCP check answer, a match's `url` is the MTI entry link when `hasEntry` is true. Otherwise it is the
     API's `url` when it passes the existing source-link allowlist in `apps/mcp/src/links.ts` (for GHSA, the
     `github.com/advisories/GHSA-…` shape). Otherwise it is the MTI search page for the id: add a `search` page
     to `mtiLink` (`/search?q=<id>`).
   - The MCP answer passes the API's `summary` under `untrusted.summary`, capped like `title`.
4. **`mti_get_entry` for ids MTI holds only as package records.** When `/v1/entries/:id` answers 404, the tool
   asks a new read-only API route, `GET /v1/packages/advisories/:id`. It returns the active package records whose
   `vuln_key` or `source_id` equals the id (use `package_advisories_by_vuln` and the primary key): per record
   the source, source id, status, severity, summary, `malicious`, reviewed, url, published, modified, and up to
   50 affected ranges (ecosystem, name, type, introduced, fixed, last affected). The same licence rules as the
   check apply (hidden sources dropped, link-only sources id, source and url only). The tool then answers
   `found: true` with `entryPage: false` and those facts, with outside text under `untrusted`. With no
   records it answers as today. The route uses the same auth as the other `/v1/packages` routes.
5. **Rejected CVEs don't drive answers.**
   - The lookup also reads the rejected CVEs among the match keys, in the same batch as the affected rows:
     `SELECT source_id, modified FROM advisories WHERE source = 'cve-list' AND status = 'rejected' AND
     source_id IN (SELECT value FROM json_each(?1))`.
   - A match whose key is rejected gets the signal-free priority `note`, unless it is malicious, exploited in the
     wild or used by ransomware (then the existing rules apply). It carries `rejected: true` in the API match
     and in the MCP answer.
   - Rejected matches never choose `upgradeTo`. When every match is rejected, `upgradeTo` is null and the note
     says, for the first one: `cve.org rejected <CVE> on <date>; <source name> (<source id>) still lists it. No
     upgrade is suggested for a rejected record.`
6. **The upgrade steps past a version that is affected by another record.**
   - In `pickUpgrade`, when the candidate is covered by an active row, and that row is from a full-display,
     reviewed record with a valid `fixed` that the comparer puts above the candidate, the candidate becomes that
     `fixed` and is checked again. At most 5 steps.
   - Rows from hidden sources, unreviewed rows, rows with no fix, and rejected records still stop the
     suggestion, as today. The stop note names the blocking record only when its source is visible:
     `<v> is affected by <id> too, so no upgrade is suggested.` For a hidden source, keep today's wording.
   - A suggestion reached by stepping names what it also clears:
     `<v> fixes every match above, and also <id>, which affects <first candidate>, according to <source> (…)`.
     Keep the existing "Confirm … exists in the registry" sentence.
   - Expected for lodash 4.17.20 on staging: `upgradeTo` 4.18.1.

The MCP tool output schemas change (`hasEntry` stays API-only; `rejected`, `untrusted.summary`, the
`mti_get_entry` fallback shape and the search link are new). Update the tool hash and the schema tests.

## Tests

- Parser: a GHSA record with `database_specific.cwe_ids: ["CWE-506"]` gives `malicious: true`; a `MAL-` record
  and an OpenSSF record give true; a CWE-79 record gives false.
- Linker and loader: the flag is written; a stored row that differs only by the flag is rewritten.
- `affected-backfill` with `only: 'malicious'`: sends only malicious records, writes its own state key, leaves
  `state.json` byte-for-byte unchanged, resumes from its own `after`, and respects the cap.
- Check (`apps/api`), with the staging shapes above as fixtures:
  - event-stream 3.3.6 → `fix_now`, signal `malicious`, `upgradeTo` 4.0.0 with the exposure sentence;
    flatmap-stream 0.1.1 → `fix_now`, no upgrade, the malicious note.
  - zod 3.23.8 → `note`, `rejected: true`, `upgradeTo` null, the rejection note with the date.
  - A rejected match beside a real one: the upgrade comes from the real one only.
  - A rejected match that is also in KEV keeps `fix_now`.
  - lodash 4.17.20 → `upgradeTo` 4.18.1, the note names CVE-2026-2950.
  - Stepping stops at 5; a blocking row from a hidden source is never named and never used as a step.
  - `hasEntry` true only with a `vulns` row.
- MCP: link choice (entry, allowed source link, search fallback; a disallowed host never appears); `summary` under
  `untrusted`; `mti_get_entry` fallback for GHSA-mh6f-8j2x-4483 returns `found: true, entryPage: false`;
  an unknown id still answers not found.
- API route: auth required, licence rules applied, 50-range cap, unknown id → 404.
- `pnpm build` clean, and the Workers tests pass.

## After merge (operator, not the loop)

1. Deploy staging (the migration applies first). Rebuild the staging jobs template after the workers.
2. Refresh the `github-advisory-db` lake with a `first-load` (its `url` set to the archive of the branch's head
   commit, no `cursor`). Lake records parsed before this change carry no CWE.
3. Start `affected-backfill` with `only: 'malicious'` and `sources: ['github-advisory-db']`. It sends only the
   CWE-506 records (about 420 upstream).
4. The refresh re-opens the source in the main pass too, which would re-send every GHSA record. Set the main
   state's `completedAt` for `github-advisory-db` past the refresh's part.
5. Check `npm event-stream 3.3.6`, `npm zod 3.23.8` and `npm lodash 4.17.20` through the staging MCP.
6. Production only after the owner approves: the same order.

## Not in scope

- Entry pages on the web site for cold records (records not in the hot set).
- Making malicious records part of the hot set.
- Other CWEs (507, 912) as malicious markers.
- Rejected CVEs that MTI doesn't hold as `cve-list` advisories.
- The affected-backfill re-sending unchanged records when a source is reopened.

## How to revert

`git revert` the merge and redeploy. The new column stays (it's ignored by the old code, and its default is 0).
The malicious pass's state file can be deleted.
