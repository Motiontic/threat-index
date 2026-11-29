import { describe, expect, it } from 'vitest';
import { ECOSYSTEMS } from './packages';
import {
  checkProductVersion,
  cpeNameKey,
  cpeProductKey,
  isStackItemId,
  nameKey,
  newStackItemId,
  packageToolId,
  parseNameKey,
  parseToolId,
  priorityOf,
  productKey,
  rankOf,
  STACK_VERSION_CHECKS,
  slugPart,
  TOOL_VULN_VIA,
  toolApiPath,
  toolPagePath,
  toolTerms,
} from './tools';
import { CURATED_TOOLS } from './tools-curated';
import type { ProductVersions } from './types';

describe('slugPart', () => {
  it('slugs', () => {
    expect(slugPart('Notepad++')).toBe('notepad-plus-plus');
    expect(slugPart('AT&T')).toBe('at-and-t');
    expect(slugPart('Café Münch')).toBe('cafe-munch');
    expect(slugPart('..a.b..')).toBe('a.b');
    expect(slugPart('---')).toBeNull();
    expect(slugPart('a'.repeat(100))).toBe('a'.repeat(64));
    expect(slugPart(`${'a'.repeat(63)}-b`)).toBe('a'.repeat(63));
  });
});

describe('productKey', () => {
  it.each([
    ['Apache Software Foundation', 'Apache Log4j2', 'apache/log4j2'],
    ['apache', 'log4j', 'apache/log4j'],
    ['n/a', 'n/a', null],
    ['Microsoft Corporation', 'Internet Explorer', 'microsoft/internet-explorer'],
    ['n8n', 'n8n', 'n8n/n8n'],
    ['Notepad++', 'Notepad++', 'notepad-plus-plus/notepad-plus-plus'],
    ['AT&T', 'Router', 'at-and-t/router'],
    ['AG', 'Thing', 'ag/thing'],
    ['pkg', 'x', 'pkg-/x'],
    ['Foo, Inc.', 'Bar', 'foo/bar'],
    ['Foo Co Ltd', 'Bar', 'foo/bar'],
    ['Foo Systems', 'Bar', 'foo-systems/bar'],
    ['Foo', 'Unknown', null],
    ['Foo', '*', null],
  ])('%s / %s', (v, p, want) => {
    expect(productKey(v, p)).toBe(want);
  });
  it('keeps a product that equals the vendor', () => {
    expect(productKey('Foo', 'Foo')).toBe('foo/foo');
  });
});

describe('cpe', () => {
  it('names', () => {
    expect(cpeNameKey('cpe:2.3:a:Apache:Log4j:2.14.1:*:*:*:*:*:*:*')).toBe('cpe:a:apache:log4j');
    expect(cpeNameKey('cpe:2.3:a:apache:log4j')).toBe('cpe:a:apache:log4j');
    expect(cpeNameKey('cpe:2.3:a:*:log4j:1')).toBeNull();
    expect(cpeNameKey('cpe:2.3:a:apache:-:1')).toBeNull();
    expect(cpeNameKey('cpe:2.3:x:apache:log4j:1')).toBeNull();
    expect(cpeNameKey('cpe:2.3:a:apache')).toBeNull();
    expect(cpeNameKey('cpe:2.2:a:apache:log4j:1')).toBeNull();
    expect(cpeNameKey('cpe:2.3:a:foo\\:bar:x:1')).toBeNull();
    expect(cpeNameKey('cpe:2.3:a:a\\+b:x:1')).toBe('cpe:a:a+b:x');
  });
  it('product keys read _ as a space', () => {
    expect(cpeProductKey('cpe:2.3:a:apache_software_foundation:log4j_core:1')).toBe('apache/log4j-core');
    expect(cpeProductKey('cpe:2.3:a:*:x:1')).toBeNull();
  });
});

describe('name keys', () => {
  it('round trip', () => {
    const k = nameKey('cna', 'Apache Software Foundation', 'Log4j2') as string;
    expect(k).toBe('cna:apache/log4j2');
    expect(parseNameKey(k)).toEqual({ via: 'cna', productKey: 'apache/log4j2' });
    for (const via of ['adp', 'kev', 'csaf'] as const) {
      expect(parseNameKey(nameKey(via, 'a', 'b') as string)).toEqual({ via, productKey: 'a/b' });
    }
    expect(nameKey('cna', 'n/a', 'x')).toBeNull();
    const c = parseNameKey('cpe:a:a+b:x');
    expect(c).toEqual({ via: 'cpe', cpe: 'cpe:2.3:a:a\\+b:x' });
    expect(cpeNameKey((c as { cpe: string }).cpe)).toBe('cpe:a:a+b:x');
    expect(parseNameKey('cpe:a:apache:log4j')).toEqual({ via: 'cpe', cpe: 'cpe:2.3:a:apache:log4j' });
  });
  it('refuses junk', () => {
    for (const k of [
      '',
      'cna',
      'cna:Apache/x',
      'cna:pkg:npm/x',
      'foo:a/b',
      'cpe:z:a:b',
      'cpe:a:*:b',
      'cna:a/b/c',
    ])
      expect(parseNameKey(k), k).toBeNull();
  });
});

describe('tool IDs', () => {
  const samples: [string, string][] = [
    ['npm', 'lodash'],
    ['npm', '@Babel/Core'],
    ['PyPI', 'Lang_Flow'],
    ['Go', 'github.com/gin-gonic/gin'],
    ['Maven', 'org.apache.logging.log4j:log4j-core'],
    ['crates.io', 'Serde_Json'],
    ['RubyGems', 'rails'],
    ['NuGet', 'Newtonsoft.Json'],
    ['Packagist', 'Laravel/Framework'],
    ['Hex', 'phoenix'],
    ['Pub', 'http'],
    ['SwiftURL', 'github.com/apple/swift-nio'],
    ['GitHub Actions', 'actions/checkout'],
    ['Debian', 'openssl'],
    ['Ubuntu', 'openssl'],
    ['Alpine', 'openssl'],
    ['Red Hat', 'openssl'],
  ];
  it('covers every ecosystem', () => {
    expect(new Set(samples.map(([e]) => e))).toEqual(new Set(ECOSYSTEMS));
  });
  it.each(samples)('round-trips %s %s', (eco, name) => {
    const id = packageToolId(eco as never, name) as string;
    expect(id).not.toBeNull();
    const p = parseToolId(id);
    expect(p?.kind).toBe('package');
    if (p?.kind !== 'package') return;
    expect(p.ecosystem).toBe(eco);
    expect(packageToolId(p.ecosystem, p.name)).toBe(id);
    expect(toolPagePath(id)).toMatch(/^\/tools\/pkg\/[a-z]+\/[^/]+$/);
    expect(toolApiPath(id)).toMatch(/^\/v1\/tools\/pkg\/[a-z]+\/[^/]+$/);
  });
  it('examples', () => {
    expect(packageToolId('npm', 'lodash')).toBe('pkg:npm/lodash');
    expect(packageToolId('npm', '@babel/core')).toBe('pkg:npm/%40babel%2Fcore');
    expect(packageToolId('Maven', 'org.apache.logging.log4j:log4j-core')).toBe(
      'pkg:maven/org.apache.logging.log4j%3Alog4j-core',
    );
    expect(packageToolId('Go', 'github.com/gin-gonic/gin')).toBe('pkg:golang/github.com%2Fgin-gonic%2Fgin');
    expect(toolPagePath('pkg:npm/%40babel%2Fcore')).toBe('/tools/pkg/npm/%40babel%2Fcore');
    expect(toolApiPath('apache/log4j')).toBe('/v1/tools/p/apache/log4j');
    expect(toolPagePath('apache/log4j')).toBe('/tools/p/apache/log4j');
    expect(parseToolId('apache/log4j')).toEqual({
      kind: 'product',
      key: 'apache/log4j',
      vendor: 'apache',
      product: 'log4j',
    });
    expect(parseToolId('pkg-/x')?.kind).toBe('product');
  });
  it('refuses non-canonical IDs', () => {
    for (const id of [
      '',
      'pkg/x',
      'pkg:npm/LODASH',
      'pkg:npm/@babel/core',
      'pkg:npm/%40babel/core',
      'pkg:nope/x',
      'pkg:npm/',
      'pkg:npm/%2E%2E',
      'pkg:npm/..',
      'pkg:npm/%zz',
      'Apache/log4j',
      'apache/log4j/x',
      'apache',
      '-a/b',
      'a/b-',
      `a/${'b'.repeat(300)}`,
    ]) {
      expect(parseToolId(id), id).toBeNull();
      expect(toolPagePath(id), id).toBeNull();
      expect(toolApiPath(id), id).toBeNull();
    }
  });
});

describe('toolTerms, ranks', () => {
  it('terms come from display text, deduplicated and bounded', () => {
    expect(toolTerms('Apache Log4j', 'Apache', ['Log4j2'])).toEqual(['apache', 'log4j', 'log4j2']);
    expect(toolTerms('x'.repeat(100), 'a', []).includes('x'.repeat(100))).toBe(false);
    const many = Array.from({ length: 100 }, (_, i) => `term${i}`);
    expect(toolTerms('a', 'b', many).length).toBe(32);
  });
  it('rank and priority are inverse', () => {
    for (const p of ['fix_now', 'fix_soon', 'plan', 'note'] as const) expect(priorityOf(rankOf(p))).toBe(p);
    expect(rankOf('fix_now')).toBe(0);
    expect(rankOf('note')).toBe(3);
  });
});

describe('checkProductVersion', () => {
  const v = (x: ProductVersions) => x;
  it('hits an affected range and clears a version outside every comparable one', () => {
    const s = v({
      statements: [{ status: 'affected', version: '2.0.0', lessThan: '2.15.0', versionType: 'semver' }],
    });
    expect(checkProductVersion('2.14.1', s)).toBe('hit');
    expect(checkProductVersion('2.15.0', s)).toBe('clear');
    expect(checkProductVersion('1.9.0', s)).toBe('clear');
  });
  it('exact', () => {
    const s = v({ statements: [{ status: 'affected', version: '1.2.3' }] });
    expect(checkProductVersion('1.2.3', s)).toBe('hit');
    expect(checkProductVersion('1.2.4', s)).toBe('clear');
  });
  it('default affected with an unaffected range', () => {
    const s = v({
      defaultStatus: 'affected',
      statements: [{ status: 'unaffected', version: '0', lessThan: '2.0', versionType: 'custom' }],
    });
    expect(checkProductVersion('1.5', s)).toBe('unknown');
    expect(checkProductVersion('3.0', s)).toBe('hit');
    expect(checkProductVersion('abc', s)).toBe('hit');
    expect(checkProductVersion('1.0', v({ defaultStatus: 'affected', statements: [] }))).toBe('hit');
  });
  it('custom type: dotted numbers compare, text does not', () => {
    const s = v({
      statements: [{ status: 'affected', version: '1.0', lessThan: '1.10', versionType: 'custom' }],
    });
    expect(checkProductVersion('1.9', s)).toBe('hit');
    expect(checkProductVersion('1.10', s)).toBe('clear');
    const t = v({ statements: [{ status: 'affected', version: 'a', lessThan: 'c', versionType: 'custom' }] });
    expect(checkProductVersion('b', t)).toBe('unknown');
  });
  it('lessThan * means no upper bound; lower bounds from the start', () => {
    const s = v({
      statements: [{ status: 'affected', version: '3.0', lessThan: '*', versionType: 'semver' }],
    });
    expect(checkProductVersion('9.0.0', s)).toBe('hit');
    expect(checkProductVersion('2.9.0', s)).toBe('clear');
    for (const lo of ['0', '*', 'unspecified', 'n/a', '']) {
      const z = v({
        statements: [{ status: 'affected', version: lo, lessThanOrEqual: '1.0.0', versionType: 'semver' }],
      });
      expect(checkProductVersion('0.5.0', z), lo).toBe('hit');
      expect(checkProductVersion('1.0.1', z), lo).toBe('clear');
    }
  });
  it('excluded lower bound', () => {
    const s = v({
      statements: [
        {
          status: 'affected',
          version: '1.0.0',
          lowerExcluded: true,
          lessThan: '2.0.0',
          versionType: 'semver',
        },
      ],
    });
    expect(checkProductVersion('1.0.0', s)).toBe('clear');
    expect(checkProductVersion('1.0.1', s)).toBe('hit');
  });
  it('hasChanges is never clear', () => {
    const s = v({
      statements: [
        { status: 'affected', version: '1.0.0', lessThan: '2.0.0', versionType: 'semver', hasChanges: true },
      ],
    });
    expect(checkProductVersion('3.0.0', s)).toBe('unknown');
  });
  it('an affected statement that cannot be compared next to one that can', () => {
    const s = v({
      statements: [
        { status: 'affected', version: 'a', lessThan: 'c', versionType: 'custom' },
        { status: 'affected', version: '1.0', lessThan: '2.0', versionType: 'custom' },
      ],
    });
    expect(checkProductVersion('1.5', s)).toBe('hit');
    expect(checkProductVersion('5.0', s)).toBe('unknown');
  });
  it('no statements is unknown', () => {
    expect(checkProductVersion('1.0', { statements: [] })).toBe('unknown');
  });
  it('only unaffected or unknown statements that miss the version give unknown', () => {
    const s = {
      statements: [
        { status: 'unaffected' as const, version: '1.0', lessThan: '2.0', versionType: 'semver' },
        { status: 'unknown' as const, version: '3.0', versionType: 'semver' },
      ],
    };
    expect(checkProductVersion('5.0', s)).toBe('unknown');
  });
  it('an unaffected range that covers the version gives clear', () => {
    const s = {
      statements: [{ status: 'unaffected' as const, version: '1.0', lessThan: '2.0', versionType: 'semver' }],
    };
    expect(checkProductVersion('1.5', s)).toBe('clear');
  });
});

describe('stack item IDs', () => {
  it('are 22 base64url characters and differ', () => {
    const a = newStackItemId();
    const b = newStackItemId();
    expect(a).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(isStackItemId(a)).toBe(true);
    expect(a).not.toBe(b);
  });
  it('refuses', () => {
    expect(isStackItemId('a'.repeat(21))).toBe(false);
    expect(isStackItemId('a'.repeat(23))).toBe(false);
    expect(isStackItemId(`${'a'.repeat(21)}+`)).toBe(false);
    expect(isStackItemId(`${'a'.repeat(21)}/`)).toBe(false);
    expect(isStackItemId(`${'a'.repeat(21)}=`)).toBe(false);
    expect(isStackItemId('')).toBe(false);
  });
});

describe('curated list', () => {
  it('is consistent', () => {
    const seen = new Set<string>();
    const keys = new Set(CURATED_TOOLS.map((t) => t.key));
    for (const t of CURATED_TOOLS) {
      expect(parseToolId(t.key)?.kind).toBe('product');
      expect(t.name.length).toBeLessThanOrEqual(120);
      expect(t.vendor.length).toBeLessThanOrEqual(120);
      expect(t.spellings.length).toBeLessThanOrEqual(50);
      expect(t.packages.length).toBeLessThanOrEqual(50);
      for (const s of t.spellings) {
        expect(parseNameKey(s), s).not.toBeNull();
        expect(seen.has(s), s).toBe(false);
        seen.add(s);
        expect(keys.has(s)).toBe(false);
      }
      for (const p of t.packages) {
        expect(parseToolId(p)?.kind, p).toBe('package');
        expect(seen.has(p), p).toBe(false);
        seen.add(p);
      }
    }
    expect(CURATED_TOOLS.map((t) => t.key)).toContain('apache/log4j');
  });
});

describe('round 3: productKey', () => {
  const pairs: [string, string][] = [
    ['Microsoft', 'Microsoft .NET Framework 4.8'],
    ['Apache', 'Apache .htaccess'],
    ['Microsoft', '.NET'],
    ['Foo', '...'],
    ['Foo', 'Foo'],
    ['Foo Inc.', 'Foo Inc. Foo'],
    ['Notepad++', 'Notepad++'],
    ['AT&T', 'AT&T Router'],
    ['C++ Co', 'C++'],
    ['a', 'a-.b'],
    ['a', 'a.-b'],
    ['a', 'a--b'],
    ['a..b', 'c..d'],
    ['.x', '.y'],
    ['x.', 'y.'],
    ['Apache Software Foundation', 'Apache.'],
    ['Apache', 'Apache -'],
    ['Apache', 'Apache N/A'],
    ['Foo', 'Foo unknown'],
    ['pkg', 'pkg'],
    ['pkg', 'pkg-x'],
    ['pkg', 'x'],
    ['PKG Inc', 'y'],
    ['Foo', 'foo-.'],
    ['Foo', 'foo-.-bar'],
    ['Foo', 'foo--bar'],
    ['Foo', 'foo-bar-'],
    ['Foo', '.foo'],
    ['Foo S.A.', 'Bar 1.0'],
    ['Foo B.V.', 'Bar'],
    ['Foo S.R.L.', 'Bar'],
    ['Foo Inc.', 'Bar'],
    ['Foo, Inc.', 'Bar'],
    ['Zoë Ünïcode', 'Prödükt'],
    ['日本', 'ソフト'],
    ['x', 'x-x'],
    ['x', 'x.x'],
    ['1', '1'],
    ['1.0', '1.0.1'],
    ['A_B', 'C_D'],
    ['Foo  Bar', '  Baz  Qux '],
    ["O'Reilly", 'Book (2nd ed.)'],
    ['Foo', 'Foo/Bar'],
    ['Foo/Bar', 'Baz'],
    ['a'.repeat(100), 'b'.repeat(100)],
  ];
  it('has at least 40 pairs', () => {
    expect(pairs.length).toBeGreaterThanOrEqual(40);
  });
  it.each(pairs)('%s / %s gives a key parseToolId accepts, or null', (v, p) => {
    const key = productKey(v, p);
    if (key === null) return;
    expect(parseToolId(key)?.kind).toBe('product');
    expect(toolPagePath(key)).not.toBeNull();
    expect(toolApiPath(key)).not.toBeNull();
  });
  it('trims after dropping the vendor prefix', () => {
    expect(productKey('Microsoft', 'Microsoft .NET Framework 4.8')).toBe('microsoft/net-framework-4.8');
    expect(productKey('Apache', 'Apache .htaccess')).toBe('apache/htaccess');
  });
  it('strips vendor suffixes written with dots', () => {
    for (const v of ['Foo S.A.', 'Foo B.V.', 'Foo S.R.L.', 'Foo Inc.', 'Foo S. A.', 'Foo, Inc.']) {
      expect(productKey(v, 'Bar')).toBe('foo/bar');
    }
    expect(productKey('S.A.', 'Bar')).toBe('s.a/bar');
  });
});

describe('round 3: packageToolId, slug form', () => {
  it('is null when the name does not normalise', () => {
    expect(packageToolId('npm', 'a b')).toBeNull();
  });
  it('refuses product IDs slugPart would not make', () => {
    for (const id of ['a--b/x', 'x/a--b', 'x/-a', 'a-/x', 'A/x']) expect(parseToolId(id)).toBeNull();
    expect(parseToolId('pkg-/x')).not.toBeNull();
  });
});

describe('round 3: every version affected is not evidence', () => {
  const none = ['n/a', 'unspecified', '*', '0', ''];
  it.each(none)('affected %j alone is unknown', (v) => {
    for (const asked of ['1.0.0', '0', 'n/a']) {
      expect(checkProductVersion(asked, { statements: [{ status: 'affected', version: v }] })).toBe(
        'unknown',
      );
    }
  });
  it('affected with no version alone is unknown', () => {
    expect(checkProductVersion('1.0.0', { statements: [{ status: 'affected' }] })).toBe('unknown');
  });
  it('next to a comparable statement that covers it, hit', () => {
    expect(
      checkProductVersion('1.5.0', {
        statements: [
          { status: 'affected', version: 'n/a' },
          { status: 'affected', version: '1.0.0', lessThan: '2.0.0', versionType: 'semver' },
        ],
      }),
    ).toBe('hit');
  });
  it('next to a comparable range that does not cover it, still unknown', () => {
    expect(
      checkProductVersion('3.0.0', {
        statements: [
          { status: 'affected', version: 'n/a' },
          { status: 'affected', version: '1.0.0', lessThan: '2.0.0', versionType: 'semver' },
        ],
      }),
    ).toBe('unknown');
  });
});

describe('round 3: CHECK constants', () => {
  it('are declared', () => {
    expect([...TOOL_VULN_VIA]).toEqual(['cna', 'adp', 'cpe', 'kev', 'csaf']);
    expect([...STACK_VERSION_CHECKS]).toEqual(['any', 'hit', 'unknown']);
  });
});
