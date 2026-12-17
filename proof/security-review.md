# Security review — epss-vulnrichment

Fresh-context, read-only security reviewer (subagent), over `git diff main...6afbd4c` (52 files).
Result: **no blocking findings**; 4 non-blocking.

1. `parseEpss` copied `model_version` / `score_date` from the file header into every row with only a 10-char date check; CVE regex had no digit cap (non-blocking). **Fixed**: header values must match `MODEL` / `SCORE_DATE` patterns or the run fails; CVE ids capped at 7 digits. Tests in `epss-diff.test.ts` (`parseEpss header`).
2. Legacy `vulns.epss` fallback (entries.ts, packages-answer.ts) not gated on the `epss` source being visible (non-blocking). **Fixed**: fallback returns null unless `epss` is visible.
3. Loader inbox allowlist is shared by all job kinds; a compromised sandbox of another kind could write the EPSS / vulnrichment tables (non-blocking). **Closed as follow-up**: same pre-existing design as `vulns` and `fix_refs`; per-kind write allowlists in the loader are a cross-cutting change outside this lane.
4. Turning off `cisa-vulnrichment` ingest does not stop `vulnrichment` rows, because the `cve-list` parser emits them from the same ADP container (non-blocking). **Closed as intended**: CVE List records carry the identical CISA-ADP container (CC0); display is gated on `cisa-vulnrichment` in the entry API, packages answer and MCP. Documented in PROOF Risk.

Checked and sound (reviewer's summary): `internal-jobs` epss read gated to kind `epss-diff`, table/PK from fixed maps,
bound params; downloads HTTPS-only with 1 GiB compressed and gunzip caps; dated URLs only from parsed dates; numeric
range checks; Vulnrichment keys/dates/SSVC/CVSS/CWE validated; all SQL bound (`json_each(?1)`); gating on entry,
packages answer and MCP; MCP fields allowlisted/patterned; web renders React text only; no secrets or `.env` in diff.
