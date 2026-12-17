import { fixUrl, KERNEL_MAINLINE_REPO, KERNEL_STABLE_REPO } from '@ti/core/fix-commits';
import type { AdvisoryRecord } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { fixture } from '../../../test/fixtures';
import { parseCveRecord } from '../src/cve-json5';
import { cveFixesOf, emptySkips, fixesOf, matchFixUrl, patchFixesOf } from '../src/fixes';
import { parseNvd } from '../src/nvd';

const sha = (c: string) => c.repeat(40);
const advisories = (r: { records: unknown[] }, source: string) =>
  r.records.filter(
    (x) => 'sourceId' in (x as object) && (x as AdvisoryRecord).source === source,
  ) as AdvisoryRecord[];
const cna = (name: string) => JSON.parse(fixture('cve-list', name)).containers.cna;

describe('fix extraction from CVE records (fix-sources-cve)', () => {
  // protects=AC1: the kernel CNA's git ranges give the fixing commit of each stable branch, never the introducer;
  // fails_when=a `version` (introducing) SHA, a git entry without lessThan, or a semver bound becomes a fix;
  // no_claim=that every kernel record has this shape (the hand check covers real records).
  it('AC1: a real kernel record gives its three lessThan commits in the stable repo', () => {
    const skips = emptySkips();
    const fixes = cveFixesOf(cna('cve-kernel.json'), skips);
    expect(fixes).toEqual([
      { repo: KERNEL_STABLE_REPO, sha: '9a3a2ae5efbbcaed37551218abed94e23c537157', kind: 'git_range' },
      { repo: KERNEL_STABLE_REPO, sha: 'd151b94967c8247005435b63fc60f8f4baa320da', kind: 'git_range' },
      { repo: KERNEL_STABLE_REPO, sha: 'a71874379ec8c6e788a61d71b3ad014a8d9a5c08', kind: 'git_range' },
    ]);
    const all = JSON.stringify(fixes);
    for (const introducer of [
      'c03185f4a23e7f89d84c9981091770e876e64480',
      'c3a5e3e872f3688ae0dc57bb78ca633921d96a91',
      '8d5863cb33aa424fc27115ee945ad6b96ae2facb',
    ])
      expect(all).not.toContain(introducer);
    expect(skips).toEqual(emptySkips());
  });

  // protects=AC2: only patch-tagged git links count, with kernel short links mapped to the stable repo;
  // fails_when=an untagged commit or a non-git patch link becomes a fix, or a tag in another case is missed;
  // no_claim=that patch tags are correct upstream (precision is measured by the hand check).
  it('AC2: patch-tagged commit and PR count; untagged and non-git links do not', () => {
    expect(cveFixesOf(cna('cve-patch-tags.json'))).toEqual([
      { repo: 'https://github.com/example/lib', sha: sha('c'), kind: 'ref_fix' },
      { repo: 'https://github.com/example/lib', pr: 77, kind: 'pr' },
      { repo: KERNEL_STABLE_REPO, sha: sha('e'), kind: 'ref_fix' },
    ]);
    expect(matchFixUrl(`https://git.kernel.org/linus/${sha('a')}`, { kernel: true })).toEqual({
      repo: KERNEL_MAINLINE_REPO,
      sha: sha('a'),
    });
    expect(
      matchFixUrl(`https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net.git/commit/?id=${sha('b')}`, {
        kernel: true,
      }),
    ).toEqual({ repo: 'https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net', sha: sha('b') });
  });

  // protects=AC3: the cve-list advisory record carries fixes, with or without packages, and never when rejected;
  // fails_when=a kernel record emits no advisory, gets an `affected`, or a rejected record carries fixes;
  // no_claim=how the loader stores the record (linker tests).
  it('AC3: parseCveRecord emits fixes for a kernel record; packages and fixes share one record', () => {
    // vulns.git files carry no dates; the backfill job adds NVD's published/lastModified before parsing.
    expect(() => parseCveRecord(fixture('cve-list', 'cve-kernel.json'))).toThrow(/no usable dateUpdated/);
    const dated = JSON.parse(fixture('cve-list', 'cve-kernel.json'));
    dated.cveMetadata.datePublished = '2026-01-10T10:00:00.000Z';
    dated.cveMetadata.dateUpdated = '2026-03-02T08:00:00.000Z';
    const kernel = advisories(parseCveRecord(dated), 'cve-list');
    expect(kernel).toHaveLength(1);
    expect(kernel[0]?.fixes).toHaveLength(3);
    expect(kernel[0]?.affected).toBeUndefined();
    expect(kernel[0]?.status).toBe('active');

    const both = advisories(parseCveRecord(fixture('cve-list', 'cve-patch-tags.json')), 'cve-list');
    expect(both).toHaveLength(1);
    expect(both[0]?.fixes).toHaveLength(3);

    const rejected = structuredClone(dated);
    rejected.cveMetadata.state = 'REJECTED';
    rejected.containers.cna.rejectedReasons = [{ lang: 'en', value: 'Duplicate.' }];
    const r = advisories(parseCveRecord(rejected), 'cve-list');
    expect(r).toHaveLength(1);
    expect(r[0]?.status).toBe('rejected');
    expect(r[0]?.fixes).toBeUndefined();
  });

  // protects=AC4: NVD emits an active advisory only for Patch-tagged git links; fails_when=the GHSA page or the
  // untagged PR becomes a fix, a CVE with only non-git patch links emits a record, or rejected output changes;
  // no_claim=NVD tag accuracy (hand check).
  it('AC4: parseNvd emits the two patch commits of a real record, and nothing for non-git patches', () => {
    const doc = JSON.parse(fixture('nvd', 'patch-refs.json'));
    const a = advisories(parseNvd(doc), 'nvd');
    expect(a).toHaveLength(1);
    expect(a[0]).toMatchObject({
      sourceId: 'CVE-2024-29041',
      status: 'active',
      url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-29041',
      reviewed: false,
    });
    expect(a[0]?.fixes).toEqual([
      {
        repo: 'https://github.com/expressjs/express',
        sha: '0867302ddbde0e9463d0564fea5861feb708c2dd',
        kind: 'ref_fix',
      },
      {
        repo: 'https://github.com/expressjs/express',
        sha: '0b746953c4bd8e377123527db11f9cd866e39f94',
        kind: 'ref_fix',
      },
    ]);

    const cve = doc.vulnerabilities[0].cve;
    cve.references = cve.references.filter((x: { url: string }) => !x.url.includes('/commit/'));
    expect(advisories(parseNvd(doc), 'nvd')).toEqual([]);
    expect(patchFixesOf(cve.references)).toEqual([]);

    const rejected = advisories(parseNvd(fixture('nvd', 'rejected.json')), 'nvd');
    expect(rejected.map((x) => x.status)).toEqual(['rejected']);
    expect(rejected[0]?.fixes).toBeUndefined();
  });

  // protects=AC5: kernel URL patterns stay off for OSV; fails_when=an OSV reference to git.kernel.org becomes a
  // fix; no_claim=the rest of #80's OSV output (fixes.test.ts keeps its expectations unchanged).
  it('AC5: OSV extraction ignores git.kernel.org links', () => {
    const osv = {
      id: 'OSV-2026-1',
      modified: '2026-01-01T00:00:00Z',
      references: [{ type: 'FIX', url: `https://git.kernel.org/stable/c/${sha('a')}` }],
    };
    expect(fixesOf(osv)).toEqual([]);
    expect(matchFixUrl(`https://git.kernel.org/stable/c/${sha('a')}`)).toBeNull();
  });

  // protects=AC7: kernel fix URLs are the short forms the kernel CNA publishes; fails_when=the URL for the stable,
  // mainline or another git.kernel.org repo changes; no_claim=that the URL resolves (not fetched in tests).
  it('AC7: fixUrl gives git.kernel.org short links', () => {
    expect(fixUrl(KERNEL_STABLE_REPO, { sha: sha('a') })).toBe(`https://git.kernel.org/stable/c/${sha('a')}`);
    expect(fixUrl(KERNEL_MAINLINE_REPO, { sha: sha('a') })).toBe(`https://git.kernel.org/linus/${sha('a')}`);
    expect(fixUrl('https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net', { sha: sha('b') })).toBe(
      `https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net.git/commit/?id=${sha('b')}`,
    );
  });
});
