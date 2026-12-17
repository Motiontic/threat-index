import type { AdvisoryRecord } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { FIX_REF_COLUMNS, fixRefRows, fixRefWrites } from './fixes';
import { link } from './link';
import { makeFake } from './testing/fake-deps';

const sha = (c: string) => c.repeat(40);
const REPO = 'https://github.com/o/r';

function rec(over: Partial<AdvisoryRecord> = {}): AdvisoryRecord {
  return {
    source: 'github-advisory-db',
    sourceId: 'GHSA-aaaa-bbbb-cccc',
    vulnKey: 'CVE-2019-1',
    status: 'active',
    published: '2019-01-01T00:00:00Z',
    modified: '2019-01-02T00:00:00Z',
    affected: [{ ecosystem: 'npm', name: 'left-pad', fixed: '1.0.1', rangeType: 'SEMVER' }],
    fixes: [
      { repo: REPO, sha: sha('a'), kind: 'ref_fix' },
      { repo: REPO, pr: 3, kind: 'pr' },
    ],
    ...over,
  };
}

describe('fixRefRows', () => {
  // protects=the per-record rows the loader derives fix_commits from; fails_when=a record from a non-fix
  // source, a withdrawn or malicious record, or a fix with a non-canonical repo gets rows; no_claim=parser output.
  it('gives one row per fix, with the record columns in table order', () => {
    const rows = fixRefRows(rec());
    expect(rows).toEqual([
      {
        source: 'github-advisory-db',
        source_id: 'GHSA-aaaa-bbbb-cccc',
        repo: REPO,
        ref: sha('a'),
        vuln_key: 'CVE-2019-1',
        kind: 'ref_fix',
        ecosystem: 'npm',
        published: '2019-01-01T00:00:00Z',
        record_modified: '2019-01-02T00:00:00Z',
        cves: null,
      },
      expect.objectContaining({ ref: 'pr:3', kind: 'pr' }),
    ]);
    expect(Object.keys(rows[0] as object)).toEqual([...FIX_REF_COLUMNS]);
  });

  it('gives no rows for other sources, withdrawn or malicious records, or bad fixes', () => {
    expect(fixRefRows(rec({ source: 'debian' }))).toEqual([]);
    expect(fixRefRows(rec({ status: 'withdrawn' }))).toEqual([]);
    expect(fixRefRows(rec({ malicious: true }))).toEqual([]);
    expect(
      fixRefRows(
        rec({
          fixes: [
            { repo: 'https://github.com/O/R', sha: sha('a'), kind: 'ref_fix' },
            { repo: REPO, sha: 'zz', kind: 'ref_fix' },
            { repo: REPO, pr: 3, kind: 'ref_web' },
          ],
        }),
      ),
    ).toEqual([]);
  });

  it('uses the source id as the vuln key when there is no CVE', () => {
    expect(fixRefRows(rec({ vulnKey: null }))[0]?.vuln_key).toBe('GHSA-aaaa-bbbb-cccc');
  });
});

describe('fixRefWrites (AC5)', () => {
  // protects=idempotent re-runs and correct removals; fails_when=unchanged rows are re-sent, a removed fix is
  // left behind, or a withdrawn record keeps rows; no_claim=the D1 statements (loader Workers test).
  it('returns [] when the stored rows equal the new rows', () => {
    const rows = fixRefRows(rec());
    expect(
      fixRefWrites(
        rows,
        rows.map((r) => ({ ...r })),
      ),
    ).toEqual([]);
  });

  it('upserts a changed row and deletes a removed one', () => {
    const before = fixRefRows(rec());
    const after = fixRefRows(
      rec({ modified: '2019-02-01T00:00:00Z', fixes: [{ repo: REPO, sha: sha('a'), kind: 'git_range' }] }),
    );
    const out = fixRefWrites(after, before);
    expect(out).toEqual([
      { table: 'fix_refs', op: 'upsert', row: { ...after[0] } },
      {
        table: 'fix_refs',
        op: 'delete',
        row: { source: 'github-advisory-db', source_id: 'GHSA-aaaa-bbbb-cccc', repo: REPO, ref: 'pr:3' },
      },
    ]);
  });

  it('a withdrawn record gives deletes only', () => {
    const stored = fixRefRows(rec());
    const out = fixRefWrites(fixRefRows(rec({ status: 'withdrawn' })), stored);
    expect(out.map((r) => r.op)).toEqual(['delete', 'delete']);
  });
});

describe('link() writes fix_refs', () => {
  // protects=the ongoing 3-hour path: a cold GHSA record with fixes reaches fix_refs, a re-link writes nothing,
  // and withdrawing it removes them; fails_when=any of those break; no_claim=the loader's fix_commits derive.
  it('a cold record gets fix_refs rows; linking again gives none; withdrawing deletes them', async () => {
    const f = makeFake();
    const out = await link([rec()], f.deps);
    const fixRows = out.rows.filter((r) => r.table === 'fix_refs');
    expect(fixRows.map((r) => [r.op, r.row.ref])).toEqual([
      ['upsert', sha('a')],
      ['upsert', 'pr:3'],
    ]);
    f.apply(out.rows);
    const again = await link([rec()], f.deps);
    expect(again.rows.filter((r) => r.table === 'fix_refs')).toEqual([]);
    const gone = await link([rec({ status: 'withdrawn', modified: '2019-03-01T00:00:00Z' })], f.deps);
    expect(gone.rows.filter((r) => r.table === 'fix_refs').map((r) => r.op)).toEqual(['delete', 'delete']);
  });

  it('records from sources without fixes never read fix_refs', async () => {
    const f = makeFake();
    await link([rec({ source: 'debian', sourceId: 'DSA-1-1', fixes: undefined })], f.deps);
    expect(f.reads.map((r) => r.table)).not.toContain('fix_refs');
  });
});
