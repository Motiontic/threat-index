import { describe, expect, it } from 'vitest';
import { type FixDbRow, fixesQuery, parseFixesParams, toFixItem } from '../src/lib/fixes';

// SPEC fix-sources-cve, owner decisions of 2026-12-17: grade filter, grade and bisected on items, and stale rows
// (short SHA, bare repo url) never served.

const SHA = 'c'.repeat(40);
const row = (o: Partial<FixDbRow> = {}): FixDbRow => ({
  vuln_key: 'CVE-2024-0001',
  repo: 'https://github.com/acme/lib',
  ref: SHA,
  sha: SHA,
  pr: null,
  url: `https://github.com/acme/lib/commit/${SHA}`,
  origin: 'cna_git',
  confidence: 'high',
  grade: 'gold',
  bisected: 0,
  evidence: JSON.stringify([{ source: 'cve-list', sourceId: 'CVE-2024-0001', kind: 'git_range' }]),
  ecosystems: '[]',
  published: '2024-03-01T00:00:00Z',
  first_seen: '2026-12-01T00:00:00.000Z',
  ...o,
});
const visible = () => true;
const params = (qs: string) => {
  const r = parseFixesParams(new URLSearchParams(qs));
  if (!r.ok) throw new Error(`bad_param ${r.param}`);
  return r.params;
};

describe('grade parameter', () => {
  // protects=a buyer can read gold or silver across origins; fails_when=grade=gold reads only advisory rows, an
  // unknown grade is accepted, or the default changes what #80 callers get; no_claim=the SQL plan (no index).
  it('defaults to any; a grade without an origin reads every origin; an explicit origin is kept', () => {
    expect(params('')).toMatchObject({ grade: 'any', origin: 'advisory' });
    expect(params('grade=gold')).toMatchObject({ grade: 'gold', origin: 'any' });
    expect(params('grade=silver&origin=patch_ref')).toMatchObject({ grade: 'silver', origin: 'patch_ref' });
    expect(params('grade=any')).toMatchObject({ grade: 'any', origin: 'advisory' });
    expect(parseFixesParams(new URLSearchParams('grade=bronze'))).toEqual({ ok: false, param: 'grade' });
    expect(parseFixesParams(new URLSearchParams('grade=gold&grade=silver'))).toEqual({
      ok: false,
      param: 'grade',
    });
  });

  it('adds one bound grade clause, and none for any', () => {
    const q = fixesQuery(params('grade=gold'), undefined);
    expect(q.sql).toContain('grade = ?');
    expect(q.sql).not.toContain('origin = ?');
    expect(q.binds).toContain('gold');
    expect(fixesQuery(params(''), undefined).sql).not.toContain('grade =');
  });
});

describe('toFixItem grades and stale rows', () => {
  it('serves grade and bisected, and leaves them out when absent', () => {
    expect(toFixItem(row(), visible)).toMatchObject({ grade: 'gold' });
    expect(toFixItem(row(), visible)).not.toHaveProperty('bisected');
    const fuzz = toFixItem(row({ origin: 'advisory', grade: null, bisected: 1 }), visible);
    expect(fuzz).toMatchObject({ bisected: true });
    expect(fuzz).not.toHaveProperty('grade');
    expect(toFixItem(row({ grade: 'platinum' as never }), visible)).toBeNull();
  });

  it('never serves a short SHA or a stored bare repo url; the url is rebuilt', () => {
    const short = 'c'.repeat(39);
    expect(toFixItem(row({ ref: short, sha: short }), visible)).toBeNull();
    const ghost = 'https://git.ghostscript.com/mupdf';
    expect(toFixItem(row({ repo: ghost, url: ghost }), visible)?.url).toBe(
      `https://git.ghostscript.com/?p=mupdf.git;a=commit;h=${SHA}`,
    );
    const unknown = 'https://git.example.org/x';
    expect(toFixItem(row({ repo: unknown, url: unknown }), visible)).toBeNull();
    expect(toFixItem(row({ sha: 'd'.repeat(40) }), visible)).toBeNull();
  });
});
