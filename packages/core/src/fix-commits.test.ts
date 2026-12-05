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
        confidence: 'high',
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
