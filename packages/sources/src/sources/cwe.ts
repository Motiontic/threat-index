import { src } from '../define';

export default src('cwe', 'CWE', 'Weakness types', 'heavy', 'weekly', 'on', {
  heavy: true,
  credit: 'Source: CWE™ (MITRE)',
  parser: 'cwe',
  pull: {
    heavy: {
      url: 'https://cwe.mitre.org/data/xml/cwec_latest.xml.zip',
      // "CWE List Version 5.1" sits at byte 10,702 of the page (17 Dec 2026), past the default 4 KB read, so every
      // run since 24 Nov failed with "version not found". The server ignores Range and sends all ~48 KB anyway.
      version: {
        url: 'https://cwe.mitre.org/data/downloads.html',
        pattern: 'CWE List Version ([\\d.]+)',
        bytes: 65_536,
      },
    },
  },
});
