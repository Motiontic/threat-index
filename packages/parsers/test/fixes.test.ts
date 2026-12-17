import { fixUrl, normaliseRepo } from '@ti/core/fix-commits';
import type { AdvisoryRecord } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { fixture } from '../../../test/fixtures';
import { emptySkips, fixesOf, MAX_FIXES, matchFixUrl } from '../src/fixes';
import { parse as parseOsv } from '../src/osv';
import { parse as parseDebian } from '../src/osv-debian';
import { parse as parseGhsa } from '../src/osv-ghsa';
import { parse as parseUbuntu } from '../src/osv-ubuntu';

const advisory = (r: { records: unknown[] }) =>
  r.records.find((x) => 'sourceId' in (x as object)) as AdvisoryRecord;

const sha = (c: string) => c.repeat(40);

describe('fix extraction from OSV records', () => {
  // protects=GIT-range fixed commits reach AdvisoryRecord.fixes; fails_when=introduced/last_affected SHAs or a
  // non-SHA `fixed` become fixes, or the affected output changes; no_claim=real PYSEC data (hand-written fixture).
  it('AC1: a GIT range gives its 40-hex fixed SHAs only, and affected is unchanged', () => {
    const out = parseOsv(fixture('osv', 'osv-git-range.json'));
    const a = advisory(out);
    expect(a.fixes).toEqual([
      { repo: 'https://github.com/example-org/example-pkg', sha: sha('a'), kind: 'git_range' },
      { repo: 'https://github.com/example-org/example-pkg', sha: sha('b'), kind: 'git_range' },
    ]);
    expect(a.affected).toEqual([
      { ecosystem: 'PyPI', name: 'example-pkg', fixed: '1.2.3', rangeType: 'ECOSYSTEM' },
    ]);
    const skips = emptySkips();
    fixesOf(JSON.parse(fixture('osv', 'osv-git-range.json')), skips);
    expect(skips.badSha).toBe(1);
  });

  // protects=reference links of every supported shape, merged per (repo, sha) with the strongest kind;
  // fails_when=an INTRODUCED commit, a branch history link, or a duplicate appears; no_claim=real GHSA data.
  it('AC2: GHSA references give one GitHub commit (FIX wins), a PR, a GitLab and a Bitbucket commit', () => {
    const a = advisory(parseGhsa(fixture('github-advisory-db', 'ghsa-fix-refs.json')));
    expect(a.fixes).toEqual([
      { repo: 'https://github.com/example/lib', sha: sha('c'), kind: 'ref_fix' },
      { repo: 'https://github.com/example/lib', pr: 42, kind: 'pr' },
      { repo: 'https://gitlab.com/group/sub/project', sha: sha('e'), kind: 'ref_web' },
      { repo: 'https://bitbucket.org/team/repo', sha: sha('f'), kind: 'ref_other' },
    ]);
  });

  // protects=the 50-fix cap and the profiles that must give no fixes; fails_when=a withdrawn, malicious,
  // Debian or Ubuntu record carries fixes, or more than 50 are kept; no_claim=none beyond protects.
  it('AC3: caps at MAX_FIXES; withdrawn, malicious, Debian and Ubuntu records give none', () => {
    const many = Array.from({ length: 60 }, (_, i) => ({
      type: 'WEB',
      url: `https://github.com/o/r/commit/${i.toString(16).padStart(40, '0')}`,
    }));
    const base = {
      id: 'PYSEC-2026-1',
      modified: '2026-01-01T00:00:00Z',
      aliases: ['CVE-2026-1'],
      affected: [{ package: { ecosystem: 'PyPI', name: 'p' } }],
      references: many,
    };
    expect(advisory(parseOsv(base)).fixes).toHaveLength(MAX_FIXES);
    const skips = emptySkips();
    fixesOf(base, skips);
    expect(skips.overCap).toBe(10);
    expect(advisory(parseOsv({ ...base, withdrawn: '2026-01-02T00:00:00Z' })).fixes).toBeUndefined();
    expect(advisory(parseOsv({ ...base, id: 'MAL-2026-1' })).fixes).toBeUndefined();
    const deb = { ...base, id: 'DSA-1-1', affected: [{ package: { ecosystem: 'Debian:12', name: 'p' } }] };
    expect(advisory(parseDebian(deb))?.fixes).toBeUndefined();
    const ubu = {
      ...base,
      id: 'UBUNTU-CVE-2026-1',
      affected: [{ package: { ecosystem: 'Ubuntu:24.04', name: 'p' } }],
    };
    expect(advisory(parseUbuntu(ubu))?.fixes).toBeUndefined();
  });

  it('a short SHA that prefixes a full one in the same repo is folded into it; any other is dropped', () => {
    // fix-sources-cve defect 3 (owner-approved): a short SHA no full one extends is dropped and counted.
    const skips = emptySkips();
    const fixes = fixesOf(
      {
        references: [
          { type: 'WEB', url: `https://github.com/o/r/commit/${sha('a').slice(0, 7)}` },
          { type: 'FIX', url: `https://github.com/o/r/commit/${sha('a')}` },
          { type: 'WEB', url: `https://github.com/other/r/commit/${sha('a').slice(0, 7)}` },
        ],
      },
      skips,
    );
    expect(fixes).toEqual([{ repo: 'https://github.com/o/r', sha: sha('a'), kind: 'ref_fix' }]);
    expect(skips.badSha).toBe(1);
  });

  it('a GIT range with an unusable repo is skipped and counted', () => {
    const skips = emptySkips();
    const fixes = fixesOf(
      {
        affected: [
          { ranges: [{ type: 'GIT', repo: 'git@github.com:o/r.git', events: [{ fixed: sha('a') }] }] },
        ],
      },
      skips,
    );
    expect(fixes).toEqual([]);
    expect(skips.badRepo).toBe(1);
  });
});

describe('normaliseRepo', () => {
  // protects=one canonical spelling per repo, so the same commit from two sources joins; fails_when=case, .git,
  // www, query, fragment or scheme variants produce different keys, or unsafe URLs are accepted; no_claim=none.
  it.each([
    ['https://github.com/Owner/Repo', 'https://github.com/owner/repo'],
    ['https://www.github.com/owner/repo.git', 'https://github.com/owner/repo'],
    ['http://github.com/owner/repo/', 'https://github.com/owner/repo'],
    ['git://github.com/owner/repo.git', 'https://github.com/owner/repo'],
    ['git+https://github.com/owner/repo.git', 'https://github.com/owner/repo'],
    ['https://github.com/owner/repo?tab=readme#x', 'https://github.com/owner/repo'],
    ['https://gitlab.com/Group/Sub/Project', 'https://gitlab.com/group/sub/project'],
    ['https://gitlab.gnome.org/GNOME/glib.git', 'https://gitlab.gnome.org/GNOME/glib'],
    [
      'https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git',
      'https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux',
    ],
  ])('%s -> %s', (input, expected) => {
    expect(normaliseRepo(input)).toBe(expected);
  });

  it.each([
    'git@github.com:owner/repo.git',
    'ssh://git@github.com/owner/repo',
    'javascript:alert(1)',
    'https://github.com/owner',
    'https://github.com/owner/repo/tree/main',
    'https://user:pw@example.com/repo',
    'https://example.com:8443/repo',
    'https://example.com/a/../b',
    'https://example.com/a%20b',
    `https://example.com/${'a'.repeat(400)}`,
    'https://localhost/repo',
    'https://metadata.google.internal/x/y',
    'https://git.corp/x/y',
    'https://printer.local/x/y',
    'https://gitlab.example/g/p',
    'https://git.home.arpa/x/y',
  ])('rejects %s', (input) => {
    expect(normaliseRepo(input)).toBeNull();
  });
});

describe('matchFixUrl and fixUrl', () => {
  it('matches PR commit views and commit pages with .patch, but not compare or branch views', () => {
    expect(matchFixUrl(`https://github.com/o/r/pull/7/commits/${sha('a')}`)).toEqual({
      repo: 'https://github.com/o/r',
      sha: sha('a'),
    });
    expect(matchFixUrl(`https://github.com/o/r/commit/${sha('a')}.patch`)?.sha).toBe(sha('a'));
    expect(matchFixUrl('https://gitlab.com/g/p/-/merge_requests/12')).toEqual({
      repo: 'https://gitlab.com/g/p',
      pr: 12,
    });
    expect(matchFixUrl('https://github.com/o/r/compare/v1...v2')).toBeNull();
    expect(matchFixUrl('https://github.com/o/r/commits/main')).toBeNull();
    expect(matchFixUrl('https://github.com/o/r/pull/7/commits/zzz')).toBeNull();
    expect(matchFixUrl(`https://github.com/o/r/commit/${sha('a')}x`)).toBeNull();
  });

  it('builds commit and PR URLs per host, and gives none for an unknown host', () => {
    expect(fixUrl('https://github.com/o/r', { sha: sha('a') })).toBe(
      `https://github.com/o/r/commit/${sha('a')}`,
    );
    expect(fixUrl('https://gitlab.com/g/p', { sha: sha('a') })).toBe(
      `https://gitlab.com/g/p/-/commit/${sha('a')}`,
    );
    expect(fixUrl('https://bitbucket.org/t/r', { sha: sha('a') })).toBe(
      `https://bitbucket.org/t/r/commits/${sha('a')}`,
    );
    expect(fixUrl('https://github.com/o/r', { pr: 3 })).toBe('https://github.com/o/r/pull/3');
    // fix-sources-cve defect 1 (owner-approved): never a bare repo link; an unknown host has no commit page.
    expect(fixUrl('https://git.example.org/x', { sha: sha('a') })).toBeNull();
  });
});
