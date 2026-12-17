import type { AdvisoryRecord } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { linkedCve, parse as parseOsv } from '../src/osv';

// SPEC fix-sources-cve defect 4. Shaped on GO-2026-6936: aliases only GHSA-pjff-c2wc-f6jm, links CVE-2026-48769 on NVD.

const SHA = 'b'.repeat(40);
const go = (references: { type: string; url: string }[], aliases = ['GHSA-pjff-c2wc-f6jm']) => ({
  id: 'GO-2026-6936',
  modified: '2026-12-01T00:00:00Z',
  aliases,
  affected: [{ package: { ecosystem: 'Go', name: 'example.com/m' } }],
  references: [{ type: 'FIX', url: `https://github.com/o/r/commit/${SHA}` }, ...references],
});
const advisory = (r: { records: unknown[] }) =>
  r.records.find((x) => 'sourceId' in (x as object)) as AdvisoryRecord;

describe('linkedCve', () => {
  // protects=the narrow rule; fails_when=a CVE mentioned in a non-CVE page, or one of several, is taken;
  // no_claim=how many staging records change key (measured by the backfill dry run).
  it('takes the one CVE whose NVD, cve.org or MITRE page is linked', () => {
    expect(linkedCve(go([{ type: 'WEB', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-48769' }]))).toBe(
      'CVE-2026-48769',
    );
    expect(linkedCve(go([{ type: 'WEB', url: 'https://www.cve.org/CVERecord?id=cve-2026-48769' }]))).toBe(
      'CVE-2026-48769',
    );
    expect(
      linkedCve(go([{ type: 'WEB', url: 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-48769' }])),
    ).toBe('CVE-2026-48769');
  });
  it('takes none when several CVEs are linked, or a CVE only appears inside another URL', () => {
    expect(
      linkedCve(
        go([
          { type: 'WEB', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1' },
          { type: 'WEB', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-2' },
        ]),
      ),
    ).toBeNull();
    expect(linkedCve(go([{ type: 'WEB', url: 'https://example.com/CVE-2026-48769' }]))).toBeNull();
    expect(
      linkedCve(go([{ type: 'WEB', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1?x=CVE-2026-2' }])),
    ).toBeNull();
  });
});

describe('parseOsv fixVulnKey', () => {
  it('sets fixVulnKey only for a record with fixes and no CVE alias; the record stays its own vulnerability', () => {
    const a = advisory(
      parseOsv(go([{ type: 'WEB', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-48769' }])),
    );
    expect(a.vulnKey).toBeNull();
    expect(a.fixVulnKey).toBe('CVE-2026-48769');
    const aliased = advisory(
      parseOsv(go([{ type: 'WEB', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-9' }], ['CVE-2026-48769'])),
    );
    expect(aliased.vulnKey).toBe('CVE-2026-48769');
    expect(aliased.fixVulnKey).toBeUndefined();
  });
});
