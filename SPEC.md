# Staging gaps of 17 Dec: CWE zip, raw GitHub 429, health rule, manual first-load cursor

Spec written 2026-12-18 against `main` at `d683f19` (#91), rebased on `baaf220` (#92). Branch `fix/staging-gaps-1217`. The gaps come from
`docs/evidence/staging-2026-12-17/README.md` (PR #92), "Open items" 1, 2, 4 and 5. Each fix is at its root cause and
has a test that fails without it.

## 1. CWE: unpack the `.xml.zip`

**Problem.** CWE's source URL is `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip`. The E2B `first-load` job's
`file` shape downloads it and gives the bytes to the parser as text, because `download()` unpacks only `.gz`. The
job fails with `cwe: unexpected root element <M>`.

**Change.** In the `file` shape, a URL ending `.zip` is downloaded as is and unpacked with the existing on-disk zip
reader (`e2b/jobs/src/lib/zip.ts`, new `readSingleFile`). The archive must hold exactly one document with the
extension before `.zip` (`xml`). That document is parsed. The parser needs the whole document, so it is read whole,
capped at 128 MiB. Today it is 19.2 MB from a 2.1 MB zip.

**Acceptance.** A zip holding one `.xml` loads its techniques. A zip with no `.xml` or two `.xml` files fails with a
clear error and writes nothing. The real `cwec_latest.xml.zip` gives 957 weaknesses (#87 counted 957 in v5.1).

## 2. raw.githubusercontent.com 429: read raw files through the contents API

**Problem.** At 18:00 raw.githubusercontent.com answered 429 to the cycle's first raw fetch, with the token
attached, while the token had 4,844 of 5,000 api.github.com requests left. The host stopped until midnight.

**Finding (numbers in `docs/evidence/raw-github-429-2026-12-18.md`).**

- Raw answers carry no rate-limit headers, with or without the token. The limit is the shared egress IP's, and MTI
  can neither see nor budget it.
- The contents API with `Accept: application/vnd.github.raw` returns the same bytes, counts 1 request of the
  token's 5,000 an hour, and reports `X-RateLimit-Remaining` on every answer. The guard already reads that header.
- The busiest cycle needs about 1,430 requests, against 4,000 usable an hour.

**Change.** `packages/patterns/src/http.ts`: with a token, `request()` sends a raw file URL to
`api.github.com/repos/{o}/{r}/contents/{path}?ref={ref}` with the raw media type and the token, so it goes through
the GitHub guard as api.github.com. Without a token the raw URL stays.

**Acceptance.** With a token, no Worker request reaches raw.githubusercontent.com. Each such request goes to the
contents URL with the token and the raw media type, and is reserved and recorded as `api.github.com`. A low
`X-RateLimit-Remaining` on it fails with `github-budget`. The token is never sent across an origin change. Without
a token nothing changes.

## 3. Health rule: EPSS and Vulnrichment

**Problem.**

- EPSS shows `behind`: `SOURCE_HEALTH_QUERIES.jobs` counts only `first-load` and `big-file`, and EPSS loads through
  its daily `epss-diff` job.
- Vulnrichment shows `failing`: `CARRIED_BY` still maps it to `cve-list`, though #89 gave it its own pull and jobs.

**Change.** In `packages/core/src/source-health.ts`:

- `LOAD_JOB_KINDS = ['first-load', 'big-file', 'epss-diff']` is used by the health query and by the watchdog's
  "late" query (`apps/collector/src/watchdog.ts`), which had the same gap.
- `CARRIED_BY` and the carry logic are removed: no source is carried any more.

**Acceptance.** On D1, a completed `epss-diff` is EPSS's last success, and EPSS is `live`. A job of another kind
(a fix-commits backfill) is not counted. Vulnrichment's own completed load makes it `live` while CVE List fails.

## 4. A manual first load sets the cursor a scheduled one does

**Problem.** `start-job --kind first-load --source cisa-vulnrichment --url …/archive/<sha>.tar.gz` sends no cursor,
and ti-api stores only the target cursor from the request. The source was left with no cursor, so the next tick ran
a second first load of about 240,000 rows.

**Change.** `POST /internal/jobs` (ti-api): when a `first-load` for a git source carries no cursor and its URL is
that source's archive at a full SHA, the request gets `{ kind: 'commit', value: <sha> }`. That is exactly what
`git.ts` sends for a scheduled first load (`packages/core/src/git-archive.ts`, now shared by both). The cursor is
stored on completion, as before.

**Acceptance.** After a manual archive first load completes, `cursors` holds the commit. A cursor sent with the
request is kept as sent. Another repo's archive, a short SHA or a branch name gives no cursor.

## Out of scope: Red Hat backlog (proposal only)

The PR body proposes a fix for the Red Hat backlog (one over-size document per cycle, 3,097 left). It is not built
here.
