# nvd fixtures

- `CVE-2024-3400.json`: **real**, fetched 2026-11-23 from
  https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3400 (NVD, public domain; credit
  "This product uses the NVD API but is not endorsed or certified by the NVD."). Has a Secondary (CNA) and a Primary (NVD) CVSS 3.1 metric.
- `rejected.json`: **hand-written** 2026-11-23 (CVE-2023-99001, `vulnStatus: Rejected`).
- `pattern-*` and `PATTERNS.md` belong to the pattern tests.

Endpoint checks (status, date format) are in the run's proof/curl-checks.txt, 2026-11-23.
- `patch-refs.json`: **real**, CVE-2024-29041 taken unchanged from NVD's yearly feed
  https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz (feed timestamp 2026-12-10T03:04:02), wrapped in
  a one-entry response. Two `Patch`-tagged GitHub commits, a `Patch`-tagged GHSA page (not git) and an untagged PR.
