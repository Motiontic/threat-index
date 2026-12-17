import { parseVulnrichmentRecord } from './cve-json5';

/** cisagov/vulnrichment: the CISA-ADP container of each CVE record (see `cisaAdpRecords`). */
export const parse = parseVulnrichmentRecord;
