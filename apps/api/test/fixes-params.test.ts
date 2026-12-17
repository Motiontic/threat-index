import { describe, expect, it } from 'vitest';
import {
  cursorAfter,
  DEFAULT_FIX_LIMIT,
  decodeFixCursor,
  encodeFixCursor,
  type FixCursor,
  type FixDbRow,
  fixesQuery,
  fixItemsFrom,
  parseFixesParams,
  toFixItem,
} from '../src/lib/fixes';

const parse = (qs: string) => parseFixesParams(new URLSearchParams(qs));
const params = (qs: string) => {
  const r = parse(qs);
  if (!r.ok) throw new Error(`bad_param ${r.param}`);
  return r.params;
};
const SHA = 'a'.repeat(40);
const row = (o: Partial<FixDbRow> = {}): FixDbRow => ({
  vuln_key: 'CVE-2024-0001',
  repo: 'https://github.com/acme/lib',
  ref: SHA,
  sha: SHA,
  pr: null,
  url: `https://github.com/acme/lib/commit/${SHA}`,
  origin: 'advisory',
  confidence: 'high',
  evidence: JSON.stringify([
    { source: 'osv', sourceId: 'PYSEC-2024-1', kind: 'git_range' },
    { source: 'vulncheck', sourceId: 'VC-1', kind: 'ref_fix' },
  ]),
  ecosystems: '["PyPI"]',
  published: '2024-03-01T00:00:00Z',
  first_seen: '2026-12-01T00:00:00.000Z',
  ...o,
});

describe('parseFixesParams', () => {
  // protects=the documented defaults and the canonical ecosystem the SQL filters on;
  // fails_when=a default changes (minConfidence medium, kind commit, limit 100) or an alias is not canonicalised;
  // no_claim=that the route applies these values to SQL (see fixes.workers.test.ts).
  it('applies defaults and canonicalises the ecosystem', () => {
    expect(params('')).toEqual({
      minConfidence: 'medium',
      kind: 'commit',
      origin: 'advisory',
      grade: 'any',
      limit: DEFAULT_FIX_LIMIT,
    });
    const p = params(
      'since=2024-01-01&ecosystem=pypi&minConfidence=high&kind=any&vuln=cve-2024-1234&limit=500',
    );
    expect(p).toMatchObject({
      since: '2024-01-01',
      ecosystem: 'PyPI',
      minConfidence: 'high',
      kind: 'any',
      vuln: 'CVE-2024-1234',
      limit: 500,
    });
    expect(params('seenSince=2026-12-01T05:00:00%2B02:00').seenSince).toBe('2026-12-01T03:00:00.000Z');
    expect(params('seenSince=2026-12-01').seenSince).toBe('2026-12-01T00:00:00.000Z');
  });

  // protects=400 bad_param naming the parameter for each invalid, empty or repeated value;
  // fails_when=a malformed value is accepted, or the wrong parameter is named;
  // no_claim=the HTTP status and body shape (asserted in the Workers test).
  it.each([
    ['since=2024-13-01', 'since'],
    ['since=2024-02-30', 'since'],
    ['since=', 'since'],
    ['since=2024-01-01&since=2024-01-02', 'since'],
    ['seenSince=yesterday', 'seenSince'],
    ['seenSince=2026-12-01T10:00:00', 'seenSince'],
    ['ecosystem=cobol', 'ecosystem'],
    ['minConfidence=certain', 'minConfidence'],
    ['kind=branch', 'kind'],
    ['vuln=a%2Fb', 'vuln'],
    ['vuln=', 'vuln'],
    ['limit=0', 'limit'],
    ['limit=501', 'limit'],
    ['limit=1e2', 'limit'],
    ['cursor=@@', 'cursor'],
  ])('%s -> bad_param %s', (qs, param) => {
    expect(parse(qs)).toEqual({ ok: false, param });
  });
});

describe('fix cursor', () => {
  const cur: FixCursor = {
    mode: 'p',
    at: '2024-03-01T00:00:00Z',
    vulnKey: 'CVE-2024-0001',
    repo: 'https://github.com/acme/lib',
    ref: SHA,
  };

  // protects=the keyset position survives a round trip, including a NULL published date and a PR ref;
  // fails_when=encoding loses or alters a field; no_claim=that the SQL continues at that position.
  it('round-trips, and a typical cursor fits the MCP limit of 200 characters', () => {
    expect(decodeFixCursor(encodeFixCursor(cur))).toEqual(cur);
    const nul: FixCursor = { ...cur, at: null, ref: 'pr:42' };
    expect(decodeFixCursor(encodeFixCursor(nul))).toEqual(nul);
    const seen: FixCursor = { ...cur, mode: 's', at: '2026-12-01T00:00:00.000Z' };
    expect(encodeFixCursor(seen)).toMatch(/^[A-Za-z0-9_-]{1,200}$/);
  });

  // protects=only cursors this module made are accepted; fails_when=a forged repo, ref, mode or date passes;
  // no_claim=secrecy (the cursor is not signed; it only holds a position in public data).
  it('refuses forged or foreign cursors', () => {
    const forge = (text: string) => btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    expect(decodeFixCursor(forge(`p 2024-01-01 CVE-1 javascript:alert(1) ${SHA}`))).toBeNull();
    expect(decodeFixCursor(forge(`p 2024-01-01 CVE-1 github.com/a/b main`))).toBeNull();
    expect(decodeFixCursor(forge(`s - CVE-1 github.com/a/b ${SHA}`))).toBeNull();
    expect(decodeFixCursor(forge(`x 2024-01-01 CVE-1 github.com/a/b ${SHA}`))).toBeNull();
    expect(decodeFixCursor(forge(`p 2024-01-01 CVE-1 github.com/A/B ${SHA}`))).toBeNull();
    expect(decodeFixCursor(forge(`p 2024-01-01 CVE-1 github.com/a/b`))).toBeNull();
    expect(decodeFixCursor('x'.repeat(2000))).toBeNull();
    // A published-order cursor is refused for a first_seen-ordered query, and the reverse.
    expect(parse(`seenSince=2026-01-01&cursor=${encodeFixCursor(cur)}`)).toEqual({
      ok: false,
      param: 'cursor',
    });
    expect(parse(`cursor=${encodeFixCursor({ ...cur, mode: 's' })}`)).toEqual({ ok: false, param: 'cursor' });
  });
});

describe('fixesQuery', () => {
  // protects=input never becomes SQL text, and each filter maps to its documented condition and order;
  // fails_when=a parameter value is spliced into the SQL, or the sort or keyset columns are wrong;
  // no_claim=that D1 runs the SQL or uses the index (Workers test).
  it('binds every value and orders by the keyset', () => {
    const evil = "PyPI') OR 1=1 --";
    const p = params(
      `since=2024-01-01&ecosystem=pypi&minConfidence=medium&kind=pr&limit=10&cursor=${encodeFixCursor({
        mode: 'p',
        at: '2024-03-01',
        vulnKey: 'CVE-1',
        repo: 'https://github.com/a/b',
        ref: SHA,
      })}`,
    );
    const q = fixesQuery(p, evil);
    expect(q.sql).not.toContain('2024');
    expect(q.sql).not.toContain('PyPI');
    expect(q.sql).not.toContain(evil);
    expect(q.sql).toContain('published >= ?1');
    expect(q.sql).toContain('json_each(fix_commits.ecosystems) WHERE value = ?2');
    expect(q.sql).toContain('confidence IN (?3, ?4)');
    expect(q.sql).toContain('pr IS NOT NULL');
    expect(q.sql).toContain('(published, vuln_key, repo, ref) > (?6, ?7, ?8, ?9)');
    expect(q.sql).toMatch(/AND origin = \?10 ORDER BY published, vuln_key, repo, ref LIMIT \?11$/);
    expect(q.binds).toEqual([
      '2024-01-01',
      'PyPI',
      'high',
      'medium',
      evil,
      '2024-03-01',
      'CVE-1',
      'https://github.com/a/b',
      SHA,
      'advisory',
      11,
    ]);
    const s = fixesQuery(params('seenSince=2026-01-01&minConfidence=high'), undefined);
    expect(s.sql).toContain('first_seen >= ?1');
    expect(s.sql).toContain('confidence IN (?2)');
    expect(s.sql).toContain('sha IS NOT NULL');
    expect(s.sql).toMatch(/AND origin = \?3 ORDER BY first_seen, vuln_key, repo, ref LIMIT \?4$/);
    const any = fixesQuery(params('kind=any&minConfidence=low'), undefined);
    expect(any.sql).not.toMatch(/sha IS NOT NULL|pr IS NOT NULL/);
    expect(any.binds.slice(0, 3)).toEqual(['high', 'medium', 'low']);
  });

  // protects=rows with no published date are ordered first (as SQLite sorts NULL) and a NULL cursor continues
  // past them; fails_when=a NULL-dated cursor repeats or skips rows; no_claim=behaviour on a real D1 (Workers test).
  it('continues after a row with no published date', () => {
    const p = params(
      `cursor=${encodeFixCursor({ mode: 'p', at: null, vulnKey: 'CVE-1', repo: 'https://github.com/a/b', ref: SHA })}`,
    );
    const q = fixesQuery(p, undefined);
    expect(q.sql).toContain('(published IS NOT NULL OR (vuln_key, repo, ref) > (?3, ?4, ?5))');
    expect(cursorAfter(p, row({ published: null }))).toBe(
      encodeFixCursor({
        mode: 'p',
        at: null,
        vulnKey: 'CVE-2024-0001',
        repo: 'https://github.com/acme/lib',
        ref: SHA,
      }),
    );
  });
});

describe('toFixItem', () => {
  const visible = (s: string) => s !== 'vulncheck';

  // protects=the licence rule: evidence from a hidden source is removed and a row left with none is not returned;
  // fails_when=hidden evidence leaks or a hidden-only row is returned; no_claim=which sources are hidden in a
  // deployment (displayFor and KV, Workers test).
  it('drops hidden evidence and hidden-only rows', () => {
    const item = toFixItem(row(), visible);
    expect(item).toEqual({
      vulnKey: 'CVE-2024-0001',
      repo: 'https://github.com/acme/lib',
      sha: SHA,
      url: `https://github.com/acme/lib/commit/${SHA}`,
      origin: 'advisory',
      confidence: 'high',
      ecosystems: ['PyPI'],
      published: '2024-03-01T00:00:00Z',
      firstSeen: '2026-12-01T00:00:00.000Z',
      evidence: [{ source: 'osv', sourceId: 'PYSEC-2024-1', kind: 'git_range' }],
    });
    expect(JSON.stringify(item)).not.toContain('vulncheck');
    const hiddenOnly = row({
      evidence: JSON.stringify([{ source: 'vulncheck', sourceId: 'V', kind: 'ref_fix' }]),
    });
    expect(toFixItem(hiddenOnly, visible)).toBeNull();
    expect(toFixItem(row({ evidence: 'not json' }), visible)).toBeNull();
    expect(toFixItem(row({ confidence: 'sure' as never }), visible)).toBeNull();
    const pr = toFixItem(row({ ref: 'pr:7', sha: null, pr: 7, published: null }), visible);
    expect(pr).toMatchObject({ pr: 7 });
    expect(pr).not.toHaveProperty('sha');
    expect(pr).not.toHaveProperty('published');
  });

  // protects=the entry cap counts visible items, so hidden rows do not use up the 20 places;
  // fails_when=the cap is applied before licence filtering; no_claim=the SQL order (Workers test).
  it('fixItemsFrom fills the cap with visible items only', () => {
    const hidden = row({
      evidence: JSON.stringify([{ source: 'vulncheck', sourceId: 'V', kind: 'ref_fix' }]),
    });
    const rows = [hidden, ...Array.from({ length: 25 }, (_, i) => row({ vuln_key: `CVE-2024-${1000 + i}` }))];
    const out = fixItemsFrom(rows, visible, 20);
    expect(out).toHaveLength(20);
    expect(out[0]?.vulnKey).toBe('CVE-2024-1000');
  });
});

describe('origin (fix-sources-cve AC9, pure part)', () => {
  // protects=a caller that names no origin gets only advisory rows, as before this change; each origin filters by
  // a bound value; `any` drops the filter; anything else is a 400 naming `origin`; fails_when=the default widens,
  // the value is inlined in SQL, or a bad value is accepted; no_claim=rows read from a real D1 (Workers test).
  it('defaults to advisory, binds the value, accepts any, rejects others', () => {
    expect(params('').origin).toBe('advisory');
    const q = fixesQuery(params('origin=cna_git'), undefined);
    expect(q.sql).not.toContain('cna_git');
    expect(q.binds).toContain('cna_git');
    const any = fixesQuery(params('origin=any'), undefined);
    expect(any.sql).not.toContain('origin =');
    for (const bad of ['origin=bogus', 'origin=', 'origin=advisory&origin=any', 'origin=ADVISORY'])
      expect(parse(bad)).toEqual({ ok: false, param: 'origin' });
  });

  // protects=a row stored before migration 0007 (no origin column value) reads as advisory, and a row with an
  // unknown origin is not served; fails_when=either reaches the caller differently; no_claim=none beyond protects.
  it('toFixItem fills a missing origin with advisory and drops an unknown one', () => {
    const all = () => true;
    expect(toFixItem(row({ origin: undefined as never }), all)?.origin).toBe('advisory');
    expect(toFixItem(row({ origin: 'patch_ref' }), all)?.origin).toBe('patch_ref');
    expect(toFixItem(row({ origin: 'other' as never }), all)).toBeNull();
  });
});
