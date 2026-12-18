import { describe, expect, it } from 'vitest';
import { affectedKeyOf, affectedUnchanged } from './affected-row';

const row = {
  ecosystem: 'Ubuntu:22.04:LTS',
  name: 'qt6-base',
  source: 'ubuntu',
  source_id: 'UBUNTU-CVE-2023-51714',
  range_no: 0,
  vuln_key: 'CVE-2023-51714',
  range_type: 'ECOSYSTEM',
  introduced: '0',
  fixed: null,
  last_affected: null,
  versions: '["6.2.4"]',
};

describe('affectedUnchanged', () => {
  it('is true for the same values, false when nothing is stored', () => {
    expect(affectedUnchanged(row, { ...row })).toBe(true);
    expect(affectedUnchanged(row, undefined)).toBe(false);
  });
  it('is false when any value column differs', () => {
    for (const [c, v] of Object.entries({
      vuln_key: 'CVE-2023-1',
      range_type: 'SEMVER',
      introduced: '1',
      fixed: '6.2.4+esm3',
      last_affected: '6.2.4',
      versions: '["6.2.5"]',
    }))
      expect(affectedUnchanged({ ...row, [c]: v }, row), c).toBe(false);
  });
  it('treats a missing column as NULL, and a missing `introduced` as its default 0', () => {
    const { fixed: _f, last_affected: _l, introduced: _i, ...sparse } = row;
    expect(affectedUnchanged(sparse, row)).toBe(true);
    expect(affectedUnchanged(row, sparse)).toBe(true);
  });
  it('ignores the key columns (the caller looks the row up by key)', () => {
    expect(affectedUnchanged(row, { ...row, name: 'other' })).toBe(true);
  });
});

describe('affectedKeyOf', () => {
  it('keys on the five primary key columns only', () => {
    expect(affectedKeyOf(row)).toBe(affectedKeyOf({ ...row, fixed: 'x' }));
    expect(affectedKeyOf(row)).not.toBe(affectedKeyOf({ ...row, range_no: 1 }));
  });
});
