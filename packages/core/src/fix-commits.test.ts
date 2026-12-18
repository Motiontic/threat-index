import { describe, expect, it } from 'vitest';
import {
  atLeast,
  deriveFixCommits,
  type FixCommitRow,
  type FixRefRow,
  MAX_EVIDENCE,
  parseRef,
  readEvidence,
  refOf,
} from './fix-commits';
import type { FixKind } from './types';

const V = 'CVE-2026-1';
const R = 'https://github.com/o/r';
const NOW = '2026-12-04T00:00:00.000Z';
const sha = (c: string) => c.repeat(40);

function ref(over: Partial<FixRefRow> & { kind: FixKind; ref: string }): FixRefRow {
  return {
    source: 'github-advisory-db',
    source_id: 'GHSA-a',
    repo: R,
    vuln_key: V,
    ecosystem: 'npm',
    published: '2026-11-01T00:00:00.000Z',
    record_modified: '2026-11-02T00:00:00.000Z',
    ...over,
  };
}

const conf = (refs: FixRefRow[]) =>
  Object.fromEntries(deriveFixCommits(V, refs, [], NOW).upserts.map((u) => [u.ref, u.confidence]));

describe('deriveFixCommits confidence (AC4)', () => {
  // protects=the confidence table in SPEC part B; fails_when=one record with FIX+WEB counts as two sources, a PR
  // rises above low, or a lone FIX link is not medium; no_claim=the real-data split (measured by the dry run).
  it('a GIT range is high', () => {
    expect(conf([ref({ kind: 'git_range', ref: sha('a') })])).toEqual({ [sha('a')]: 'high' });
  });

  it('two distinct records naming one SHA is high', () => {
    expect(
      conf([
        ref({ kind: 'ref_web', ref: sha('a') }),
        ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'ref_web', ref: sha('a') }),
      ]),
    ).toEqual({ [sha('a')]: 'high' });
  });

  it('one GHSA carried by several sources is one record: a single maintainer text never makes high', () => {
    // protects=#99 review: a repository advisory and its reviewed copy in github-advisory-db (and OSV's mirror) are
    // one text; fails_when=the copies count as two independent records and lift the commit to high (silver).
    const id = 'GHSA-xxvq-65p5-xcrf';
    const copies = [
      ref({ source_id: id, kind: 'ref_web', ref: sha('a') }),
      ref({ source: 'github-repo-advisories', source_id: id, kind: 'ref_web', ref: sha('a') }),
      ref({ source: 'osv', source_id: id.toLowerCase(), kind: 'ref_web', ref: sha('a') }),
      ref({ kind: 'ref_web', ref: sha('b') }),
      ref({ kind: 'ref_web', ref: sha('c') }),
      ref({ kind: 'ref_web', ref: sha('d') }),
    ];
    expect(conf(copies)[sha('a')]).toBe('low');
    const g = deriveFixCommits(V, copies, [], NOW).upserts.find((u) => u.ref === sha('a'));
    expect(g?.grade).toBeNull();
    // A second, different record still makes it high.
    expect(
      conf([...copies, ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'ref_web', ref: sha('a') })])[
        sha('a')
      ],
    ).toBe('high');
  });

  it('one record is one source, whatever its reference types', () => {
    // The parser keeps one row per (record, repo, sha), so FIX + WEB in one record arrives as one ref_fix row.
    expect(conf([ref({ kind: 'ref_fix', ref: sha('a') })])).toEqual({ [sha('a')]: 'medium' });
  });

  it('a lone FIX link is medium even beside many other commits', () => {
    const refs = [
      ref({ kind: 'ref_fix', ref: sha('a') }),
      ...['b', 'c', 'd', 'e'].map((c) => ref({ kind: 'ref_web', ref: sha(c) })),
    ];
    const c = conf(refs);
    expect(c[sha('a')]).toBe('medium');
    expect(c[sha('b')]).toBe('low');
  });

  it('up to 3 WEB commits in one repo are medium; 4 are low', () => {
    const three = ['a', 'b', 'c'].map((c) => ref({ kind: 'ref_web', ref: sha(c) }));
    expect(Object.values(conf(three))).toEqual(['medium', 'medium', 'medium']);
    const four = [...three, ref({ kind: 'ref_web', ref: sha('d') })];
    expect(new Set(Object.values(conf(four)))).toEqual(new Set(['low']));
  });

  it("a repository advisory's text link is medium only when the text names it as the fix (ref_fix)", () => {
    // protects=evidence repo-advisory-fix-precision: the one-repo rule served links an advisory named as the origin
    // of the bug at medium; fails_when=a github-repo-advisories ref_other or ref_web is medium by the one-repo rule.
    const repoAdv = { source: 'github-repo-advisories', source_id: 'GHSA-b' };
    expect(conf([ref({ ...repoAdv, kind: 'ref_other', ref: sha('a') })])).toEqual({ [sha('a')]: 'low' });
    expect(conf([ref({ ...repoAdv, kind: 'ref_web', ref: sha('a') })])).toEqual({ [sha('a')]: 'low' });
    expect(conf([ref({ ...repoAdv, kind: 'ref_fix', ref: sha('a') })])).toEqual({ [sha('a')]: 'medium' });
    // The reviewed copy of the same GHSA naming it by a WEB link brings back the one-repo rule.
    const copy = { source: 'github-repo-advisories', source_id: 'GHSA-a' };
    expect(
      conf([ref({ ...copy, kind: 'ref_other', ref: sha('a') }), ref({ kind: 'ref_web', ref: sha('a') })]),
    ).toEqual({ [sha('a')]: 'medium' });
  });

  it('WEB commits in two repos are low', () => {
    const refs = [
      ref({ kind: 'ref_web', ref: sha('a') }),
      ref({ kind: 'ref_web', ref: sha('b'), repo: 'https://github.com/o/other' }),
    ];
    expect(new Set(Object.values(conf(refs)))).toEqual(new Set(['low']));
  });

  it('every PR is low, even when two records name it', () => {
    expect(
      conf([
        ref({ kind: 'pr', ref: 'pr:7' }),
        ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'pr', ref: 'pr:7' }),
      ]),
    ).toEqual({ 'pr:7': 'low' });
  });

  it('PRs do not count toward the 3-commit rule', () => {
    const refs = [ref({ kind: 'ref_web', ref: sha('a') }), ref({ kind: 'pr', ref: 'pr:1' })];
    expect(conf(refs)[sha('a')]).toBe('medium');
  });
});

describe('deriveFixCommits origin (fix-sources-cve AC6)', () => {
  const row = (refs: FixRefRow[]) => {
    const out = deriveFixCommits(V, refs, [], NOW).upserts;
    return Object.fromEntries(out.map((u) => [u.ref, `${u.origin}/${u.confidence}`]));
  };
  const nvd = (over: Partial<FixRefRow> & { kind: FixKind; ref: string }) =>
    ref({ source: 'nvd', source_id: V, ecosystem: null, ...over });
  const cveList = (over: Partial<FixRefRow> & { kind: FixKind; ref: string }) =>
    ref({ source: 'cve-list', source_id: V, ecosystem: null, ...over });

  // protects=gold (advisory) confidence never rises because a CVE source agrees; fails_when=GHSA ref_web + NVD
  // ref_fix becomes high ("two records") or loses the advisory origin; no_claim=real-data split (dry run).
  it('a commit named by GHSA and NVD stays advisory, rated on the GHSA row alone', () => {
    expect(row([ref({ kind: 'ref_web', ref: sha('a') }), nvd({ kind: 'ref_fix', ref: sha('a') })])).toEqual({
      [sha('a')]: 'advisory/medium',
    });
    const fourWeb = ['a', 'b', 'c', 'd'].map((c) => ref({ kind: 'ref_web', ref: sha(c) }));
    expect(row([...fourWeb, nvd({ kind: 'ref_fix', ref: sha('a') })])[sha('a')]).toBe('advisory/low');
  });

  // protects=the per-origin table: cna_git high; patch_ref medium for one small repo, else low; PRs low;
  // fails_when=any cell changes; no_claim=that the table matches measured precision (hand check, evidence dir).
  // Owner decision 2026-12-17: the patch_ref medium/low split is merged into one tier (silver), so four commits in
  // one repo are medium like one.
  it('cna_git is high; every patch_ref commit is medium (one tier); PRs low', () => {
    expect(row([cveList({ kind: 'git_range', ref: sha('a') })])).toEqual({ [sha('a')]: 'cna_git/high' });
    expect(row([nvd({ kind: 'ref_fix', ref: sha('a') })])).toEqual({ [sha('a')]: 'patch_ref/medium' });
    const four = ['a', 'b', 'c', 'd'].map((c) => nvd({ kind: 'ref_fix', ref: sha(c) }));
    expect(new Set(Object.values(row(four)))).toEqual(new Set(['patch_ref/medium']));
    expect(row([nvd({ kind: 'pr', ref: 'pr:9' })])).toEqual({ 'pr:9': 'patch_ref/low' });
    expect(row([cveList({ kind: 'ref_fix', ref: sha('a') })])).toEqual({ [sha('a')]: 'patch_ref/medium' });
  });

  // protects=two CVE sources agreeing is not a second advisory; fails_when=cve-list + nvd naming one commit is
  // rated high as "two records"; no_claim=none beyond protects.
  it('the CVE List and NVD naming the same patch commit is still one patch_ref vote', () => {
    expect(
      row([cveList({ kind: 'ref_fix', ref: sha('a') }), nvd({ kind: 'ref_fix', ref: sha('a') })]),
    ).toEqual({
      [sha('a')]: 'patch_ref/medium',
    });
  });

  // protects=a cna_git row beats a patch_ref row for the same commit; fails_when=origin picks the weaker one;
  // no_claim=none beyond protects.
  it('origin is the strongest present: cna_git over patch_ref', () => {
    expect(
      row([nvd({ kind: 'ref_fix', ref: sha('a') }), cveList({ kind: 'git_range', ref: sha('a') })]),
    ).toEqual({
      [sha('a')]: 'cna_git/high',
    });
  });
});

describe('deriveFixCommits rows', () => {
  // protects=what Basal reads: url, sha/pr, evidence order, ecosystems, earliest published, first_seen kept;
  // fails_when=a recompute changes first_seen, re-sends unchanged rows, or keeps a row no record names;
  // no_claim=the SQL upsert itself (covered by the loader Workers test).
  it('builds the row, strongest evidence first, earliest published, sorted ecosystems', () => {
    const plan = deriveFixCommits(
      V,
      [
        ref({ kind: 'ref_web', ref: sha('a'), ecosystem: 'npm', published: '2026-11-05T00:00:00.000Z' }),
        ref({
          source: 'osv',
          source_id: 'PYSEC-1',
          kind: 'git_range',
          ref: sha('a'),
          ecosystem: 'PyPI',
          published: '2026-11-03T00:00:00.000Z',
        }),
      ],
      [],
      NOW,
    );
    expect(plan.deletes).toEqual([]);
    expect(plan.upserts).toEqual([
      {
        vuln_key: V,
        repo: R,
        ref: sha('a'),
        sha: sha('a'),
        pr: null,
        url: `${R}/commit/${sha('a')}`,
        origin: 'advisory',
        confidence: 'high',
        grade: 'silver',
        bisected: 0,
        own_record: 0,
        reachable: null,
        evidence: JSON.stringify([
          { source: 'osv', sourceId: 'PYSEC-1', kind: 'git_range' },
          { source: 'github-advisory-db', sourceId: 'GHSA-a', kind: 'ref_web' },
        ]),
        ecosystems: '["PyPI","npm"]',
        published: '2026-11-03T00:00:00.000Z',
        first_seen: NOW,
        changed_at: NOW,
      },
    ]);
  });

  it('keeps first_seen, skips unchanged rows and deletes rows no record names', () => {
    const first = deriveFixCommits(
      V,
      [ref({ kind: 'ref_fix', ref: sha('a') })],
      [],
      '2026-01-01T00:00:00.000Z',
    );
    const stored: FixCommitRow[] = [
      ...first.upserts,
      { ...(first.upserts[0] as FixCommitRow), ref: sha('b'), sha: sha('b'), url: `${R}/commit/${sha('b')}` },
    ];
    const again = deriveFixCommits(V, [ref({ kind: 'ref_fix', ref: sha('a') })], stored, NOW);
    expect(again.upserts).toEqual([]);
    expect(again.deletes).toEqual([{ vuln_key: V, repo: R, ref: sha('b') }]);
    const changed = deriveFixCommits(V, [ref({ kind: 'git_range', ref: sha('a') })], stored, NOW);
    expect(changed.upserts[0]?.first_seen).toBe('2026-01-01T00:00:00.000Z');
    expect(changed.upserts[0]?.confidence).toBe('high');
  });

  it('caps evidence at MAX_EVIDENCE and ignores rows for other keys or with bad repos/refs', () => {
    const many = Array.from({ length: 25 }, (_, i) =>
      ref({ source_id: `GHSA-${String(i).padStart(2, '0')}`, kind: 'ref_web', ref: sha('a') }),
    );
    const plan = deriveFixCommits(
      V,
      [
        ...many,
        ref({ vuln_key: 'CVE-other', kind: 'ref_fix', ref: sha('c') }),
        ref({ repo: 'https://github.com/O/R', kind: 'ref_fix', ref: sha('d') }),
        ref({ kind: 'ref_fix', ref: 'not-a-sha' }),
      ],
      [],
      NOW,
    );
    expect(plan.upserts).toHaveLength(1);
    expect(readEvidence(plan.upserts[0]?.evidence)).toHaveLength(MAX_EVIDENCE);
  });
});

describe('helpers', () => {
  it('refOf / parseRef round-trip; atLeast orders confidences', () => {
    expect(parseRef(refOf({ sha: sha('a') }))).toEqual({ sha: sha('a') });
    expect(parseRef(refOf({ pr: 12 }))).toEqual({ pr: 12 });
    expect(parseRef('pr:0')).toBeNull();
    expect(parseRef('ABC1234')).toBeNull();
    expect(atLeast('high', 'medium')).toBe(true);
    expect(atLeast('low', 'medium')).toBe(false);
  });

  it('readEvidence drops malformed items', () => {
    expect(readEvidence('[{"source":"osv","sourceId":"X","kind":"pr"},{"source":1},{"kind":"bad"}]')).toEqual(
      [{ source: 'osv', sourceId: 'X', kind: 'pr' }],
    );
    expect(readEvidence('nope')).toEqual([]);
  });
});
