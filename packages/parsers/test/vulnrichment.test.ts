import { describe, expect, it } from 'vitest';
import { fixture } from '../../../test/fixtures';
import { parseCveRecord } from '../src/cve-json5';
import { parse } from '../src/vulnrichment';

type Rec = Record<string, unknown>;
const recs = (r: unknown[]) => r as Rec[];
const adpRecord = (r: unknown[]) => recs(r).find((x) => x.adpUpdated !== undefined);

describe('vulnrichment parser (cisagov/vulnrichment files)', () => {
  it('keeps every SSVC decision point and the ADP KEV date (CVE-2024-21762)', () => {
    const { records, unknownFields } = parse(fixture('vulnrichment', 'CVE-2024-21762.json')) as {
      records: unknown[];
      unknownFields: string[];
    };
    expect(adpRecord(records)).toEqual({
      vulnKey: 'CVE-2024-21762',
      source: 'cisa-vulnrichment',
      adpUpdated: '2024-05-01T19:03:24.742Z',
      exploitation: 'active',
      automatable: 'yes',
      technicalImpact: 'total',
      ssvcVersion: '2.0.3',
      ssvcAt: '2024-02-12T17:59:22.915Z',
      kevAdded: '2024-02-09',
      cwe: [],
    });
    // The same exploited signal cve-json5 emits from the same container; no KEV signal (cisa-kev owns those).
    expect(recs(records).filter((x) => x.ref === 'ssvc')).toEqual([
      {
        vulnKey: 'CVE-2024-21762',
        kind: 'exploited_wild',
        source: 'cisa-vulnrichment',
        ref: 'ssvc',
        firstSeen: '2024-02-12',
      },
    ]);
    expect(recs(records).some((x) => x.source === 'cve-list')).toBe(false);
    expect(unknownFields.filter((f) => f.startsWith('adp.ssvc'))).toEqual([]);
  });

  it('keeps the ADP CVSS with its vector and the CWE (CVE-2023-52425)', () => {
    const { records } = parse(fixture('vulnrichment', 'CVE-2023-52425.json')) as { records: unknown[] };
    expect(adpRecord(records)).toMatchObject({
      vulnKey: 'CVE-2023-52425',
      adpUpdated: '2024-08-26T19:21:24.937Z',
      exploitation: 'none',
      automatable: 'yes',
      technicalImpact: 'partial',
      cvss: 7.5,
      cvssVersion: '3.1',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      cwe: ['CWE-400'],
    });
    // SSVC "none" is stored in the row, never as a signal.
    expect(recs(records).filter((x) => x.ref === 'ssvc')).toEqual([]);
  });

  it('gives nothing for a record with no CISA-ADP container, or a rejected one', () => {
    const doc = JSON.parse(fixture('vulnrichment', 'CVE-2024-21762.json')) as {
      containers: { adp: Rec[] };
      cveMetadata: Rec;
    };
    const noAdp = {
      ...doc,
      containers: {
        ...doc.containers,
        adp: doc.containers.adp.filter((a) => (a.providerMetadata as Rec).shortName !== 'CISA-ADP'),
      },
    };
    expect((parse(JSON.stringify(noAdp)) as { records: unknown[] }).records).toEqual([]);
    const rejected = { ...doc, cveMetadata: { ...doc.cveMetadata, state: 'REJECTED' } };
    expect((parse(JSON.stringify(rejected)) as { records: unknown[] }).records).toEqual([]);
  });

  it('drops an unknown SSVC value and reports it', () => {
    const text = fixture('vulnrichment', 'CVE-2024-21762.json').replace(
      '"Automatable": "yes"',
      '"Automatable": "maybe"',
    );
    const { records, unknownFields } = parse(text) as { records: unknown[]; unknownFields: string[] };
    expect(adpRecord(records)?.automatable).toBeUndefined();
    expect(unknownFields).toContain('adp.ssvc.automatable');
  });

  it('cve-json5 emits the same ADP rows from a CVE List record', () => {
    const fromList = parseCveRecord(fixture('vulnrichment', 'CVE-2023-52425.json')).records;
    const fromRepo = (parse(fixture('vulnrichment', 'CVE-2023-52425.json')) as { records: unknown[] })
      .records;
    const adpOnly = (r: unknown[]) => recs(r).filter((x) => x.source === 'cisa-vulnrichment');
    expect(adpOnly(fromList)).toEqual(adpOnly(fromRepo));
  });
});
