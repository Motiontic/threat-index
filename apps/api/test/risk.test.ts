import { describe, expect, it } from 'vitest';
import { toEntryEpss, toEntrySsvc } from '../src/lib/risk';

const NOW = new Date('2026-12-17T12:00:00Z');
const epss = {
  key: 'CVE-1',
  epss: 0.31,
  pct: 0.97,
  model: 'v2026.06.15',
  modified: '2026-12-10T12:00:00Z',
  fetched_at: 'x',
};

describe('toEntryEpss', () => {
  it('orders history oldest first, keeps the window plus one point before it, and ends with the current value', () => {
    const out = toEntryEpss(
      {
        epss,
        asOf: '2026-12-16',
        adp: null,
        history: [
          { day: '2026-12-01', epss: 0.2, pct: 0.95, model: 'v2026.06.15' },
          { day: '2026-08-01', epss: 0.01, pct: 0.8, model: 'v2025.03.14' },
          { day: '2026-07-01', epss: 0.005, pct: 0.7, model: 'v2025.03.14' },
        ],
      },
      NOW,
    );
    expect(out?.scoreDate).toBe('2026-12-10');
    expect(out?.asOf).toBe('2026-12-16');
    expect(out?.history.map((p) => p.day)).toEqual(['2026-08-01', '2026-12-01', '2026-12-10']);
  });

  it('never says "as of" earlier than the stored value, and is absent with no score', () => {
    expect(toEntryEpss({ epss, asOf: '2026-12-01', adp: null, history: [] }, NOW)?.asOf).toBe('2026-12-10');
    expect(toEntryEpss({ epss: null, asOf: '2026-12-16', adp: null, history: [] }, NOW)).toBeUndefined();
  });
});

describe('toEntrySsvc', () => {
  it('copies set values only', () => {
    expect(
      toEntrySsvc({
        key: 'CVE-1',
        exploitation: 'none',
        automatable: null,
        technical_impact: 'partial',
        ssvc_version: '2.0.3',
        ssvc_at: null,
        kev_added: null,
        cvss: 7.5,
        cvss_version: '3.1',
        cvss_vector: null,
        cwe: '["CWE-400"]',
        modified: '2024-08-26T19:21:24.937Z',
        fetched_at: '2026-12-17T00:00:00Z',
      }),
    ).toEqual({
      exploitation: 'none',
      technicalImpact: 'partial',
      version: '2.0.3',
      cvss: 7.5,
      cvssVersion: '3.1',
      cwe: ['CWE-400'],
      updated: '2024-08-26T19:21:24.937Z',
      fetchedAt: '2026-12-17T00:00:00Z',
    });
  });
});
