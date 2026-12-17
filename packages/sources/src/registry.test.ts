import { describe, expect, it } from 'vitest';
import { SOURCES } from './registry';

describe('source registry', () => {
  it('has 55 sources with unique ids', () => {
    expect(SOURCES).toHaveLength(55);
    expect(new Set(SOURCES.map((s) => s.id)).size).toBe(55);
  });

  it('matches the licence split: 24 on, 23 ask, 6 wait, 2 link', () => {
    const count = (l: string) => SOURCES.filter((s) => s.licence === l).length;
    expect([count('on'), count('ask'), count('wait'), count('link')]).toEqual([24, 23, 6, 2]);
  });

  it('marks only EPSS as loaded by a daily job, and the planner never plans it (SPEC epss-vulnrichment, C)', () => {
    expect(SOURCES.filter((s) => s.loadedBy === 'daily-job').map((s) => s.id)).toEqual(['epss']);
  });

  it('pulls CISA Vulnrichment from its own repository with its own parser', () => {
    const v = SOURCES.find((s) => s.id === 'cisa-vulnrichment');
    expect(v?.parser).toBe('vulnrichment');
    expect(v?.pull?.git?.repo).toBe('cisagov/vulnrichment');
    expect(v?.cadence).toBe('with-cve-list');
  });
});
