# ubuntu parser fixtures

Fetched 23 Nov 2026 from `https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/<id>.json`. Ubuntu security
data, licence status `ask` (fixtures are used for tests only). `details` cut to 600 characters; reformatted JSON.

- `UBUNTU-CVE-2026-99315.json`: per-CVE kernel record, `affected` trimmed from 268 entries to the first 3.
- `USN-9176-1.json`: notice record; the parser skips it.
- `UBUNTU-CVE-2023-51714.json` and `UBUNTU-CVE-2023-51714.before.json`: one record as Ubuntu republished it on
  18 Dec 2026 (the OSV copy, `modified` 2026-12-18T00:57:38Z, fetched that day) and the version before (from
  `canonical/ubuntu-security-notices` at `10325146`, `osv/cve/2023/`, `modified` 2026-12-08). Of its seven
  ranges only `qt6-base` (Ubuntu Pro 22.04) changed: it gained `fixed` 6.2.4+dfsg-2ubuntu1.1+esm3. `affected` not trimmed.
  It was one of the 858 records of staging's 09:00 run that day (see `packages/linker/src/affected.test.ts`).
