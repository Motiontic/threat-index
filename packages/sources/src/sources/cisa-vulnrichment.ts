import { src } from '../define';

// CISA's ADP container for every CVE it has looked at: SSVC decision points (Exploitation, Automatable,
// Technical Impact), the KEV flag, CVSS and CWE. Pulled from cisagov/vulnrichment on the CVE List tick, so
// the full SSVC decision and its dateUpdated are stored per CVE (`vulnrichment` table). CVE List records carry
// the same container; `cve-json5` emits the same rows from it, so the two paths agree. Licence: CC0 1.0.
// Measured 2026-12-17: 240,165 files `YYYY/Nxxx/CVE-*.json` (bytes not measured; full CVE records, so sized like
// CVE List at about 8.4 KB a file, about 2 GB). Caps leave about 60% headroom on files and 2.5x on bytes.
export default src(
  'cisa-vulnrichment',
  'CISA Vulnrichment',
  "CISA's exploitation calls, CVSS, CWE",
  'git',
  'with-cve-list',
  'on',
  {
    parser: 'vulnrichment',
    pull: {
      git: {
        repo: 'cisagov/vulnrichment',
        branch: 'develop',
        include: ['*/*/CVE-*.json'],
        maxFiles: 400_000,
        maxBytes: 5 * 1024 ** 3,
      },
    },
  },
);
