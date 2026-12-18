import { describe, expect, it } from 'vitest';
import {
  ADVISORY_GOLD_CLEARED,
  advisoryGuardsPass,
  deriveFixCommits,
  type FixCommitRow,
  type FixRefRow,
  gradeOf,
  isKernelRepo,
  KERNEL_MAINLINE_REPO,
  KERNEL_STABLE_REPO,
} from './fix-commits';
import type { FixKind } from './types';

// SPEC fix-sources-cve, owner decision of 2026-12-17 after advisory high measured 56/59 = 94.9%: gold is cna_git only;
// advisory high is silver; an advisory row can be gold again only when it passes guard (a) own record and guard (b)
// reachable, and ADVISORY_GOLD_CLEARED is set after a fresh blind sample clears 95% on its lower bound.

const V = 'CVE-2021-39216';
const NOW = '2026-12-17T00:00:00.000Z';
const sha = (c: string) => c.repeat(40);

function ref(over: Partial<FixRefRow> & { kind: FixKind; ref: string }): FixRefRow {
  return {
    source: 'github-advisory-db',
    source_id: 'GHSA-a',
    repo: 'https://github.com/o/r',
    vuln_key: V,
    ecosystem: null,
    published: '2026-11-01T00:00:00.000Z',
    record_modified: '2026-11-02T00:00:00.000Z',
    ...over,
  };
}
const derive = (refs: FixRefRow[], stored: FixCommitRow[] = []) => deriveFixCommits(V, refs, stored, NOW);
const row = (refs: FixRefRow[], stored: FixCommitRow[] = []) =>
  derive(refs, stored).upserts[0] as FixCommitRow;

describe('advisory gold is closed until the guards and a fresh sample clear it', () => {
  // protects=no advisory row is gold today; fails_when=the flag is flipped without the evidence PR, or a guarded row
  // turns gold while it is false; no_claim=the flag's future value.
  it('ADVISORY_GOLD_CLEARED is false', () => {
    expect(ADVISORY_GOLD_CLEARED).toBe(false);
  });

  it('an advisory high row is silver even when both guards pass; cna_git stays gold', () => {
    expect(gradeOf('advisory', 'high', false, false, { ownRecord: true, reachable: 1 })).toBe('silver');
    expect(gradeOf('advisory', 'high', false, false)).toBe('silver');
    expect(gradeOf('advisory', 'high', false, true, { ownRecord: true, reachable: 1 })).toBeNull();
    expect(gradeOf('advisory', 'medium', false, false, { ownRecord: true, reachable: 1 })).toBeNull();
    expect(gradeOf('cna_git', 'high', false, false, undefined, KERNEL_STABLE_REPO)).toBe('gold');
    expect(gradeOf('patch_ref', 'medium', false, false)).toBe('silver');
  });

  // protects=owner rule "gold = kernel cna_git only" (review of #104: 6 non-kernel cna_git rows would have been gold);
  // fails_when=a non-kernel CNA's git range is graded gold; no_claim=the precision of those rows.
  it('cna_git is gold only in the kernel trees; any other repo, or none given, is silver', () => {
    expect(gradeOf('cna_git', 'high', false, false, undefined, KERNEL_MAINLINE_REPO)).toBe('gold');
    expect(isKernelRepo(KERNEL_STABLE_REPO)).toBe(true);
    for (const repo of [
      'https://github.com/openthread/openthread',
      'https://github.com/zlib-ng/minizip-ng',
      'https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next',
      '',
    ])
      expect(gradeOf('cna_git', 'high', false, false, undefined, repo), repo).toBe('silver');
    expect(gradeOf('cna_git', 'high', true, false, undefined, KERNEL_STABLE_REPO)).toBeNull();
  });

  it('both guards are needed, and an unchecked commit fails guard (b)', () => {
    expect(advisoryGuardsPass({ ownRecord: true, reachable: 1 })).toBe(true);
    expect(advisoryGuardsPass({ ownRecord: false, reachable: 1 })).toBe(false);
    expect(advisoryGuardsPass({ ownRecord: true, reachable: 0 })).toBe(false);
    expect(advisoryGuardsPass({ ownRecord: true, reachable: null })).toBe(false);
  });
});

describe('guard (a): a record about this vulnerability alone names the commit', () => {
  // protects=the CVE-2021-39216 miss (GHSA-4873-36h9-wv49 lists three CVEs and was keyed to the first);
  // fails_when=a row named only by many-CVE records passes, or an unknown count (NULL, pre-0007) passes;
  // no_claim=that a one-CVE record is always right.
  const multi = ref({
    source: 'osv',
    source_id: 'PYSEC-2021-321',
    kind: 'git_range',
    ref: sha('a'),
    cves: 3,
  });
  it('fails when only records naming several CVEs name it', () => {
    expect(row([multi, ref({ kind: 'ref_web', ref: sha('a'), cves: 3 })]).own_record).toBe(0);
  });
  it('fails when the CVE count is unknown', () => {
    expect(row([ref({ kind: 'ref_fix', ref: sha('a'), cves: null })]).own_record).toBe(0);
    expect(row([ref({ kind: 'ref_fix', ref: sha('a') })]).own_record).toBe(0);
  });
  it('passes when one record names one CVE or none', () => {
    expect(row([multi, ref({ kind: 'ref_web', ref: sha('a'), cves: 1 })]).own_record).toBe(1);
    expect(
      row([ref({ source: 'osv', source_id: 'GO-1', kind: 'ref_fix', ref: sha('a'), cves: 0 })]).own_record,
    ).toBe(1);
  });
  it('is 0 for the other origins', () => {
    expect(
      row([ref({ source: 'cve-list', source_id: V, kind: 'git_range', ref: sha('a'), cves: 1 })]).own_record,
    ).toBe(0);
  });
});

describe('guard (b): the commit was found in the stored repo', () => {
  // protects=the CVE-2023-48795 miss (a SHA not in its repo); fails_when=a derive forgets or invents the checked
  // value; no_claim=how it is checked (no checker exists yet).
  const r = ref({ kind: 'ref_fix', ref: sha('a'), cves: 1 });
  it('a new row is unchecked (null)', () => {
    expect(row([r]).reachable).toBeNull();
  });
  it('a derive keeps the stored value, and does not rewrite an unchanged row', () => {
    const first = row([r]);
    for (const v of [0, 1] as const) {
      const stored = { ...first, reachable: v };
      expect(derive([r], [stored]).upserts).toEqual([]);
      expect(
        row([r, ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'ref_web', ref: sha('a') })], [stored])
          .reachable,
      ).toBe(v);
    }
  });
  it('a PR is never checked', () => {
    expect(row([ref({ kind: 'pr', ref: 'pr:3', cves: 1 })]).reachable).toBeNull();
  });
});
