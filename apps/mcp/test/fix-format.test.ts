import { describe, expect, it } from 'vitest';
import { cleanFixItem, cleanFixItems } from '../src/tools/fix-format';

const SHA = 'b'.repeat(40);
const good = {
  vulnKey: 'CVE-2024-0001',
  repo: 'https://github.com/acme/lib',
  sha: SHA,
  url: `https://github.com/acme/lib/commit/${SHA}`,
  confidence: 'high',
  ecosystems: ['PyPI'],
  published: '2024-03-01T00:00:00Z',
  firstSeen: '2026-12-01T00:00:00.000Z',
  evidence: [{ source: 'osv', sourceId: 'PYSEC-2024-1', kind: 'git_range' }],
};

describe('cleanFixItem', () => {
  // protects=a well-formed API item reaches the agent unchanged (nulls for absent fields);
  // fails_when=a valid item is dropped or altered; no_claim=that the API sent the right rows.
  it('keeps a canonical item as it is', () => {
    expect(cleanFixItem(good)).toEqual({
      ...good,
      pr: null,
      origin: 'advisory',
      grade: null,
      bisected: false,
    });
    const pr = {
      ...good,
      sha: undefined,
      pr: 12,
      url: 'https://github.com/acme/lib/pull/12',
      confidence: 'low',
      published: undefined,
    };
    expect(cleanFixItem(pr)).toMatchObject({ sha: null, pr: 12, published: null });
    const gitlab = {
      ...good,
      repo: 'https://gitlab.com/group/sub/proj',
      url: `https://gitlab.com/group/sub/proj/-/commit/${SHA}`,
    };
    expect(cleanFixItem(gitlab)).not.toBeNull();
  });

  // protects=AC11: a forged or non-canonical repo or url from a bad API answer never reaches an agent;
  // fails_when=any of these items comes back non-null; no_claim=that every canonical https host is trustworthy
  // (normaliseRepo accepts any https host; the API only stores what parsers normalised).
  it.each([
    ['javascript: repo', { repo: 'javascript:alert(1)//github.com/a/b', url: 'javascript:alert(1)' }],
    ['data: repo', { repo: 'data:text/html,x' }],
    ['http repo', { repo: 'http://github.com/acme/lib', url: `http://github.com/acme/lib/commit/${SHA}` }],
    [
      'upper-case repo',
      { repo: 'https://github.com/Acme/Lib', url: `https://github.com/Acme/Lib/commit/${SHA}` },
    ],
    [
      '.git suffix',
      { repo: 'https://github.com/acme/lib.git', url: `https://github.com/acme/lib.git/commit/${SHA}` },
    ],
    [
      'user info',
      { repo: 'https://x@github.com/acme/lib', url: `https://x@github.com/acme/lib/commit/${SHA}` },
    ],
    ['url to another place', { url: 'https://evil.test/commit/x' }],
    ['url with a query', { url: `https://github.com/acme/lib/commit/${SHA}?x=1` }],
    ['url for another sha', { url: `https://github.com/acme/lib/commit/${'c'.repeat(40)}` }],
    ['bad sha', { sha: 'main', url: 'https://github.com/acme/lib/commit/main' }],
    ['both sha and pr', { pr: 3 }],
    ['neither sha nor pr', { sha: undefined }],
    ['bad confidence', { confidence: 'certain' }],
    ['vulnKey with markup', { vulnKey: '<b>CVE</b>' }],
    ['vulnKey with a zero-width space', { vulnKey: 'CVE-2024-\u200b1' }],
    // These pass the id pattern; clean() would rewrite them, so they are dropped.
    ['vulnKey that is a link', { vulnKey: 'javascript:alert' }],
    ['vulnKey with www.', { vulnKey: 'www.evil.test' }],
    ['no firstSeen', { firstSeen: undefined }],
    ['bad published', { published: 'last week' }],
    ['no evidence', { evidence: [] }],
    ['only bad evidence', { evidence: [{ source: 'OSV <x>', sourceId: 'a', kind: 'git_range' }] }],
    ['not an object', null],
  ])('drops an item with %s', (_name, patch) => {
    expect(cleanFixItem(patch === null ? 'x' : { ...good, ...patch })).toBeNull();
  });

  // protects=list fields are filtered item by item: bad evidence and non-canonical ecosystems are removed;
  // fails_when=a bad entry survives or a good one is lost; no_claim=caps beyond 20 (schema maxItems).
  it('filters evidence and ecosystems entry by entry', () => {
    const out = cleanFixItem({
      ...good,
      ecosystems: ['PyPI', 'pypi', 'cobol', 7],
      evidence: [
        ...good.evidence,
        { source: 'osv', sourceId: 'x y', kind: 'git_range' },
        { source: 'osv', sourceId: 'www.evil.test', kind: 'git_range' },
        { source: 'osv', sourceId: 'PYSEC-2', kind: 'introduced' },
        { source: 'github-advisory-db', sourceId: 'GHSA-aaaa-bbbb-cccc', kind: 'ref_fix' },
      ],
    });
    expect(out?.ecosystems).toEqual(['PyPI']);
    expect(out?.evidence.map((e) => e.sourceId)).toEqual(['PYSEC-2024-1', 'GHSA-aaaa-bbbb-cccc']);
  });

  // protects=the per-answer cap counts kept items and skips dropped ones; fails_when=a forged item takes a place
  // or more than max come back; no_claim=ordering (kept as the API sent it).
  it('cleanFixItems keeps at most max valid items, in order', () => {
    const forged = { ...good, repo: 'javascript:alert(1)' };
    const list = [
      forged,
      ...Array.from({ length: 12 }, (_, i) => ({ ...good, vulnKey: `CVE-2024-${1000 + i}` })),
    ];
    const out = cleanFixItems(list, 10);
    expect(out).toHaveLength(10);
    expect(out[0]?.vulnKey).toBe('CVE-2024-1000');
    expect(cleanFixItems('nope', 10)).toEqual([]);
  });
});

describe('cleanFixItem origin and kernel URLs (fix-sources-cve)', () => {
  const STABLE = 'https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux';
  const kernel = {
    ...good,
    repo: STABLE,
    url: `https://git.kernel.org/stable/c/${SHA}`,
    origin: 'cna_git',
    ecosystems: [],
    evidence: [{ source: 'cve-list', sourceId: 'CVE-2024-0001', kind: 'git_range' }],
  };

  // protects=AC7: a kernel item with the canonical short URL reaches the agent with its origin; fails_when=it is
  // dropped, or an item whose url is not fixUrl(repo, sha) is kept, or an unknown origin is passed through;
  // no_claim=that the API sends kernel rows (Workers test).
  it('keeps a kernel item, drops a forged url, and drops an unknown origin', () => {
    expect(cleanFixItem(kernel)).toMatchObject({
      origin: 'cna_git',
      url: `https://git.kernel.org/stable/c/${SHA}`,
    });
    expect(cleanFixItem({ ...kernel, url: `https://evil.example/stable/c/${SHA}` })).toBeNull();
    expect(cleanFixItem({ ...kernel, origin: 'guess' })).toBeNull();
    expect(cleanFixItem({ ...good, origin: 'patch_ref' })).toMatchObject({ origin: 'patch_ref' });
  });
});
