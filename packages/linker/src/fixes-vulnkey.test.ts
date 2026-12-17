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

describe('fix_refs.cves (guard (a))', () => {
  // protects=the CVE count reaches fix_refs; fails_when=an OSV count is dropped, or a CVE List or NVD record is not 1;
  // no_claim=the count of records stored before 0007 (NULL until parsed again).
  const base: AdvisoryRecord = {
    source: 'osv',
    sourceId: 'PYSEC-2021-321',
    vulnKey: 'CVE-2021-39216',
    status: 'active',
    modified: '2026-12-01T00:00:00Z',
    fixes: [{ repo: 'https://github.com/o/r', sha: 'd'.repeat(40), kind: 'git_range' }],
  };
  it('copies the record count, NULL when absent', () => {
    expect(fixRefRows({ ...base, cveCount: 3 }).map((r) => r.cves)).toEqual([3]);
    expect(fixRefRows(base).map((r) => r.cves)).toEqual([null]);
  });
  it('is 1 for CVE List and NVD records', () => {
    expect(
      fixRefRows({ ...base, source: 'cve-list', sourceId: 'CVE-2021-39216' }).map((r) => r.cves),
    ).toEqual([1]);
    expect(fixRefRows({ ...base, source: 'nvd', sourceId: 'CVE-2021-39216' }).map((r) => r.cves)).toEqual([
      1,
    ]);
  });
});
