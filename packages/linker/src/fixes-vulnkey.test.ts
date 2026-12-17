import type { AdvisoryRecord } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { fixRefRows } from './fixes';

// SPEC fix-sources-cve defect 4: a record with no CVE alias but one linked CVE page keys its fix rows by that CVE.

const SHA = 'a'.repeat(40);
const base: AdvisoryRecord = {
  source: 'osv',
  sourceId: 'GO-2026-6936',
  vulnKey: null,
  status: 'active',
  modified: '2026-12-01T00:00:00Z',
  fixes: [{ repo: 'https://github.com/o/r', sha: SHA, kind: 'ref_fix' }],
};

describe('fixRefRows vuln key', () => {
  // protects=GO/GHSA fix rows join the CVE's rows; fails_when=fixVulnKey is ignored, or wins over a real CVE alias;
  // no_claim=the parser's link rule (packages/parsers/test/osv-linked-cve.test.ts).
  it('uses fixVulnKey when the record has no vulnKey', () => {
    expect(fixRefRows({ ...base, fixVulnKey: 'CVE-2026-48769' }).map((r) => r.vuln_key)).toEqual([
      'CVE-2026-48769',
    ]);
  });
  it('keeps the record id without one, and the alias CVE over it', () => {
    expect(fixRefRows(base).map((r) => r.vuln_key)).toEqual(['GO-2026-6936']);
    expect(
      fixRefRows({ ...base, vulnKey: 'CVE-2026-1', fixVulnKey: 'CVE-2026-2' }).map((r) => r.vuln_key),
    ).toEqual(['CVE-2026-1']);
  });
});
