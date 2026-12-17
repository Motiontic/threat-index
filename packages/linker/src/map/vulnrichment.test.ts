import type { VulnrichmentRecord } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { link } from '../link';
import { makeFake } from '../testing/fake-deps';
import { VULNRICHMENT_COLUMNS, vulnrichmentRows } from './vulnrichment';

const rec = (over: Partial<VulnrichmentRecord> = {}): VulnrichmentRecord => ({
  vulnKey: 'CVE-2019-0001',
  source: 'cisa-vulnrichment',
  adpUpdated: '2024-05-01T19:03:24.742Z',
  exploitation: 'active',
  automatable: 'yes',
  technicalImpact: 'total',
  ssvcVersion: '2.0.3',
  ssvcAt: '2024-02-12T17:59:22.915Z',
  kevAdded: '2024-02-09',
  cwe: ['CWE-787'],
  ...over,
});

describe('vulnrichmentRows', () => {
  it('writes every column, in migration order, with the fetch time', () => {
    const [r] = vulnrichmentRows([rec()], '2026-12-17T00:00:00.000Z');
    expect(Object.keys(r?.row ?? {})).toEqual([...VULNRICHMENT_COLUMNS]);
    expect(r).toEqual({
      table: 'vulnrichment',
      op: 'upsert',
      row: {
        key: 'CVE-2019-0001',
        exploitation: 'active',
        automatable: 'yes',
        technical_impact: 'total',
        ssvc_version: '2.0.3',
        ssvc_at: '2024-02-12T17:59:22.915Z',
        kev_added: '2024-02-09',
        cvss: null,
        cvss_version: null,
        cvss_vector: null,
        cwe: '["CWE-787"]',
        modified: '2024-05-01T19:03:24.742Z',
        fetched_at: '2026-12-17T00:00:00.000Z',
      },
    });
  });

  it('keeps the newest copy of a CVE, drops bad keys, dates and values', () => {
    const rows = vulnrichmentRows(
      [
        rec({ adpUpdated: '2024-01-01T00:00:00Z', exploitation: 'poc' }),
        rec(),
        rec({ vulnKey: 'GHSA-xxxx-yyyy-zzzz' }),
        rec({ vulnKey: 'CVE-2019-0002', adpUpdated: 'yesterday' }),
        rec({ vulnKey: 'CVE-2019-0003', exploitation: 'ACTIVE!', cvss: 11, cwe: ['CWE-1', 'nope'] }),
      ],
      '2026-12-17T00:00:00.000Z',
    );
    expect(rows.map((r) => r.row.key)).toEqual(['CVE-2019-0001', 'CVE-2019-0003']);
    expect(rows[0]?.row.exploitation).toBe('active');
    expect(rows[1]?.row).toMatchObject({ exploitation: null, cvss: null, cwe: '["CWE-1"]' });
  });
});

describe('link() with Vulnrichment records', () => {
  it('writes a row for a cold CVE that has no vulns row', async () => {
    const fake = makeFake();
    const out = await link([rec({ vulnKey: 'CVE-2009-0001' })], fake.deps);
    expect(out.rows.filter((r) => r.table === 'vulnrichment').map((r) => r.row.key)).toEqual([
      'CVE-2009-0001',
    ]);
    expect(out.rows.filter((r) => r.table === 'vulns')).toEqual([]);
  });
});
