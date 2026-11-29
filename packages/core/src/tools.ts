/**
 * Software ("tools" in code): vendor products and packages. Pure helpers shared by the API, the linker, notify,
 * the MCP Worker and the web app: name slugs, tool IDs, search terms, version checks and stack item IDs.
 * No I/O. In MCP-facing text the feature is called "software", never "tool".
 */
import { baseEcosystem, type Ecosystem, normaliseName, type Priority, validVersionText } from './packages';
import { searchTerms } from './search';
import type { ProductRef, ProductVersion, ProductVersions } from './types';
import { type Comparer, comparerFor } from './versions';

export type { ProductRef, ProductVersion, ProductVersions };

export const MAX_PRODUCTS_PER_RECORD = 50;
export const MAX_TOOL_ID = 256;
export const MAX_STACK_ITEMS = 200;
export const MAX_TOOL_SEARCH_RESULTS = 20;
export const MAX_TOOL_THREATS_PAGE = 50;
export const STACK_EVENT_DAYS = 90;

const MAX_TEXT = 120;
const MAX_SLUG = 64;
const MAX_VERSION_TEXT = 64;

// --- slugs and product keys ----------------------------------------------------------------------

const cleanText = (raw: string): string =>
  raw
    .normalize('NFKD')
    .replace(/\p{M}+/gu, '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();

const trimDashDot = (s: string): string => s.replace(/^[-.]+/, '').replace(/[-.]+$/, '');

/** A lower-case slug of [a-z0-9.-], at most 64 characters, starting and ending with a letter or digit. */
export function slugPart(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const s = raw
    .normalize('NFKD')
    .replace(/\p{M}+/gu, '')
    .toLowerCase()
    .replace(/&/g, ' and ')
    .replace(/\+/g, ' plus ')
    .replace(/[^a-z0-9.]+/g, '-');
  const slug = trimDashDot(trimDashDot(s).slice(0, MAX_SLUG));
  return slug === '' ? null : slug;
}

const JUNK_NAMES: ReadonlySet<string> = new Set([
  'n/a',
  'na',
  'n-a',
  'unknown',
  'unspecified',
  'none',
  '-',
  '*',
  'various',
  'multiple',
  'all',
  'generic',
  'other',
]);

/** Longest first, so "software foundation" goes before "foundation". */
const VENDOR_SUFFIXES: readonly string[] = [
  'software foundation',
  'foundation',
  'incorporated',
  'inc',
  'llc',
  'ltd',
  'limited',
  'corporation',
  'corp',
  'co',
  'company',
  'gmbh',
  'ag',
  'se',
  'sa',
  's a',
  'bv',
  'b v',
  'plc',
  'oy',
  'ab',
  'srl',
  'pty',
].sort((a, b) => b.length - a.length);

function stripVendorSuffixes(vendor: string): string {
  let v = vendor.replace(/[.,]+$/, '').trim();
  for (;;) {
    let next: string | null = null;
    for (const sfx of VENDOR_SUFFIXES) {
      if (v.endsWith(` ${sfx}`)) {
        const rest = v
          .slice(0, -(sfx.length + 1))
          .replace(/[.,\s]+$/, '')
          .trim();
        if (rest !== '') {
          next = rest;
          break;
        }
      }
    }
    if (next === null) return v;
    v = next;
  }
}

/** `<vendor>/<product>`, or null when either part is empty or a junk placeholder. */
export function productKey(vendor: string, product: string): string | null {
  if (typeof vendor !== 'string' || typeof product !== 'string') return null;
  const v0 = cleanText(vendor);
  const p0 = cleanText(product);
  if (JUNK_NAMES.has(v0) || JUNK_NAMES.has(p0)) return null;
  const vSlug = slugPart(stripVendorSuffixes(v0));
  let pSlug = slugPart(p0);
  if (vSlug === null || pSlug === null) return null;
  if (JUNK_NAMES.has(vSlug) || JUNK_NAMES.has(pSlug)) return null;
  if (pSlug.startsWith(`${vSlug}-`) && pSlug.length > vSlug.length + 1) pSlug = pSlug.slice(vSlug.length + 1);
  return `${vSlug === 'pkg' ? 'pkg-' : vSlug}/${pSlug}`;
}

// --- CPE names -----------------------------------------------------------------------------------

/** Splits a CPE 2.3 formatted string on unescaped colons and unescapes each field. Null when malformed. */
function cpeFields(cpe: string): string[] | null {
  if (typeof cpe !== 'string' || cpe.length > 1024) return null;
  const fields: string[] = [];
  let cur = '';
  for (let i = 0; i < cpe.length; i++) {
    const ch = cpe[i] as string;
    if (ch === '\\') {
      if (i + 1 >= cpe.length) return null;
      cur += cpe[++i];
    } else if (ch === ':') {
      fields.push(cur);
      cur = '';
    } else cur += ch;
  }
  fields.push(cur);
  if (fields.length < 5 || fields[0]?.toLowerCase() !== 'cpe' || fields[1] !== '2.3') return null;
  return fields;
}

// biome-ignore lint/suspicious/noControlCharactersInRegex: rejecting control characters is the point
const CPE_BAD = /[\u0000-\u0020\u007f-\u009f\u2028\u2029:]/;

function cpeParts(cpe: string): { part: string; vendor: string; product: string } | null {
  const f = cpeFields(cpe);
  if (!f) return null;
  const part = (f[2] as string).toLowerCase();
  const vendor = (f[3] as string).toLowerCase();
  const product = (f[4] as string).toLowerCase();
  if (part !== 'a' && part !== 'o' && part !== 'h') return null;
  for (const t of [vendor, product]) {
    if (t === '' || t === '*' || t === '-' || t.length > MAX_TEXT || CPE_BAD.test(t)) return null;
  }
  return { part, vendor, product };
}

/** `cpe:<part>:<vendor>:<product>` in lower case; null for a wildcard vendor or product or a part other than a, o, h. */
export function cpeNameKey(cpe: string): string | null {
  const p = cpeParts(cpe);
  return p ? `cpe:${p.part}:${p.vendor}:${p.product}` : null;
}

/** The product key for a CPE name, with `_` read as a space. */
export function cpeProductKey(cpe: string): string | null {
  const p = cpeParts(cpe);
  return p ? productKey(p.vendor.replace(/_/g, ' '), p.product.replace(/_/g, ' ')) : null;
}

const cpeEscape = (s: string): string => s.replace(/[^a-z0-9_.-]/g, (c) => `\\${c}`);

// --- name keys -----------------------------------------------------------------------------------

type KeyVia = 'cna' | 'adp' | 'kev' | 'csaf';
const KEY_VIAS: ReadonlySet<string> = new Set(['cna', 'adp', 'kev', 'csaf']);

/** `<via>:<productKey>` for one source's spelling of a product. */
export function nameKey(via: KeyVia, vendor: string, product: string): string | null {
  if (!KEY_VIAS.has(via)) return null;
  const key = productKey(vendor, product);
  return key === null ? null : `${via}:${key}`;
}

export type ParsedNameKey =
  | { via: KeyVia; productKey: string }
  | {
      via: 'cpe' /** `cpe:2.3:<part>:<vendor>:<product>`, which `cpeNameKey` turns back into the key. */;
      cpe: string;
    };

export function parseNameKey(key: string): ParsedNameKey | null {
  if (typeof key !== 'string' || key.length > MAX_TOOL_ID) return null;
  const colon = key.indexOf(':');
  if (colon < 1) return null;
  const via = key.slice(0, colon);
  const rest = key.slice(colon + 1);
  if (KEY_VIAS.has(via)) {
    const parsed = parseToolId(rest);
    return parsed?.kind === 'product' ? { via: via as KeyVia, productKey: rest } : null;
  }
  if (via === 'cpe') {
    const m = /^([aoh]):([^:]+):([^:]+)$/.exec(rest);
    if (!m) return null;
    const cpe = `cpe:2.3:${m[1]}:${cpeEscape(m[2] as string)}:${cpeEscape(m[3] as string)}`;
    return cpeNameKey(cpe) === key ? { via: 'cpe', cpe } : null;
  }
  return null;
}

// --- tool IDs ------------------------------------------------------------------------------------

const TYPE_BY_ECOSYSTEM: Readonly<Record<Ecosystem, string>> = {
  npm: 'npm',
  PyPI: 'pypi',
  Go: 'golang',
  Maven: 'maven',
  'crates.io': 'cargo',
  RubyGems: 'gem',
  NuGet: 'nuget',
  Packagist: 'composer',
  Hex: 'hex',
  Pub: 'pub',
  SwiftURL: 'swift',
  'GitHub Actions': 'github',
  Debian: 'debian',
  Ubuntu: 'ubuntu',
  'Red Hat': 'redhat',
  Alpine: 'alpine',
};
const ECOSYSTEM_BY_TYPE: ReadonlyMap<string, Ecosystem> = new Map(
  (Object.entries(TYPE_BY_ECOSYSTEM) as [Ecosystem, string][]).map(([e, t]) => [t, e]),
);

/** `pkg:<type>/<name>`: not a package URL. The name is `normaliseName` output as one encoded segment. */
export function packageToolId(ecosystem: Ecosystem, name: string): string {
  const type = TYPE_BY_ECOSYSTEM[baseEcosystem(ecosystem) as Ecosystem] ?? String(ecosystem).toLowerCase();
  return `pkg:${type}/${encodeURIComponent(normaliseName(ecosystem, name) ?? name)}`;
}

export type ParsedToolId =
  | { kind: 'product'; key: string; vendor: string; product: string }
  | { kind: 'package'; ecosystem: Ecosystem; name: string };

const SLUG_FORM = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/;
const slugForm = (s: string): boolean => s.length <= MAX_SLUG && SLUG_FORM.test(s);

/** Null for anything that is not the one canonical spelling of a tool ID. */
export function parseToolId(id: string): ParsedToolId | null {
  if (typeof id !== 'string' || id.length === 0 || id.length > MAX_TOOL_ID) return null;
  if (id.startsWith('pkg:')) {
    const slash = id.indexOf('/');
    if (slash < 0) return null;
    const ecosystem = ECOSYSTEM_BY_TYPE.get(id.slice(4, slash));
    if (!ecosystem) return null;
    let decoded: string;
    try {
      decoded = decodeURIComponent(id.slice(slash + 1));
    } catch {
      return null;
    }
    // "." and ".." would be read as path segments in the page and API paths.
    if (decoded === '.' || decoded === '..') return null;
    const name = normaliseName(ecosystem, decoded);
    if (name === null) return null;
    return packageToolId(ecosystem, name) === id ? { kind: 'package', ecosystem, name } : null;
  }
  const parts = id.split('/');
  if (parts.length !== 2) return null;
  const [vendor, product] = parts as [string, string];
  if (vendor === 'pkg') return null;
  if (!(vendor === 'pkg-' || slugForm(vendor)) || !slugForm(product)) return null;
  return { kind: 'product', key: id, vendor, product };
}

/** The web page path for a tool ID, or null for an ID `parseToolId` refuses. The only builder of these paths. */
export function toolPagePath(id: string): string | null {
  return toolPath('/tools', id);
}

/** The API path for a tool ID, or null for an ID `parseToolId` refuses. The only builder of these paths. */
export function toolApiPath(id: string): string | null {
  return toolPath('/v1/tools', id);
}

function toolPath(base: string, id: string): string | null {
  const p = parseToolId(id);
  if (!p) return null;
  if (p.kind === 'product') return `${base}/p/${p.vendor}/${p.product}`;
  return `${base}/pkg/${TYPE_BY_ECOSYSTEM[p.ecosystem]}/${encodeURIComponent(p.name)}`;
}

// --- search terms and ranks ----------------------------------------------------------------------

/** Search terms of display text only (never of name keys or IDs): deduplicated, at most 32, each at most 64 characters. */
export function toolTerms(name: string, vendor: string, spellings: string[]): string[] {
  const out = new Set<string>();
  for (const text of [name, vendor, ...spellings]) {
    for (const t of searchTerms(String(text))) {
      if (t.length <= MAX_SLUG) out.add(t);
      if (out.size >= 32) return [...out];
    }
  }
  return [...out];
}

const PRIORITIES: readonly Priority[] = ['fix_now', 'fix_soon', 'plan', 'note'];
export const rankOf = (p: Priority): 0 | 1 | 2 | 3 => {
  const i = PRIORITIES.indexOf(p);
  return (i < 0 ? 3 : i) as 0 | 1 | 2 | 3;
};
export const priorityOf = (rank: number): Priority => PRIORITIES[rank] ?? 'note';

// --- version checks ------------------------------------------------------------------------------

const DOTTED = /^\d+(?:\.\d+){0,5}$/;
const dotted: Comparer = {
  valid: (v) => DOTTED.test(v),
  compare(a, b) {
    const x = a.split('.').map(Number);
    const y = b.split('.').map(Number);
    for (let i = 0; i < Math.max(x.length, y.length); i++) {
      const d = (x[i] ?? 0) - (y[i] ?? 0);
      if (d !== 0) return d < 0 ? -1 : 1;
    }
    return 0;
  },
};

const ECOSYSTEM_BY_VERSION_TYPE: Readonly<Record<string, Ecosystem>> = {
  semver: 'npm',
  npm: 'npm',
  maven: 'Maven',
  python: 'PyPI',
  pypi: 'PyPI',
  rpm: 'Red Hat',
  deb: 'Debian',
  dpkg: 'Debian',
};

function comparerForType(versionType: string | undefined): Comparer {
  const e = versionType === undefined ? undefined : ECOSYSTEM_BY_VERSION_TYPE[versionType.toLowerCase()];
  return (
    (e && Object.hasOwn(ECOSYSTEM_BY_VERSION_TYPE, (versionType as string).toLowerCase())
      ? comparerFor(e)
      : null) ?? dotted
  );
}

const FROM_START = new Set(['0', '*', 'unspecified', 'n/a', '']);

/** True or false when the statement can be evaluated for this version, null when a comparison is impossible. */
function covers(version: string, s: ProductVersion): boolean | null {
  const ranged = s.lessThan !== undefined || s.lessThanOrEqual !== undefined;
  if (!ranged) return s.version === undefined ? false : s.version === version;
  const c = comparerForType(s.versionType);
  if (!c.valid(version)) return null;
  const lower = s.version;
  if (lower !== undefined && !FROM_START.has(lower.toLowerCase())) {
    if (!c.valid(lower)) return null;
    const d = c.compare(version, lower);
    if (s.lowerExcluded ? d <= 0 : d < 0) return false;
  }
  if (s.lessThan !== undefined && s.lessThan !== '*') {
    if (!c.valid(s.lessThan)) return null;
    if (c.compare(version, s.lessThan) >= 0) return false;
  }
  if (s.lessThanOrEqual !== undefined) {
    if (!c.valid(s.lessThanOrEqual)) return null;
    if (c.compare(version, s.lessThanOrEqual) > 0) return false;
  }
  return true;
}

/**
 * Whether a version is named by one source's product version statements. `clear` means only "no known record
 * covers this version", never "safe".
 */
export function checkProductVersion(version: string, v: ProductVersions): 'hit' | 'clear' | 'unknown' {
  const results = v.statements.map((s) => {
    const cov = covers(version, s);
    return { s, cov, comparable: s.hasChanges !== true && cov !== null };
  });
  if (results.some((r) => r.s.status === 'affected' && r.cov === true)) return 'hit';
  if (
    v.defaultStatus === 'affected' &&
    !results.some((r) => r.s.status === 'unaffected' && r.comparable && r.cov === true)
  ) {
    return 'hit';
  }
  if (
    results.length > 0 &&
    v.defaultStatus !== 'affected' &&
    results.filter((r) => r.s.status === 'affected').every((r) => r.comparable)
  ) {
    return 'clear';
  }
  return 'unknown';
}

// --- stack item IDs ------------------------------------------------------------------------------

const MAX_STACK_ITEM_ID = 512;

function b64urlEncode(text: string): string {
  let bin = '';
  for (const b of new TextEncoder().encode(text)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(s: string): string | null {
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(
      Uint8Array.from(bin, (c) => c.charCodeAt(0)),
    );
  } catch {
    return null;
  }
}

/** base64url of `toolKey + '\n' + version`: the id of a stack item in URLs. The version is '' for any version. */
export function stackItemId(toolKey: string, version: string): string {
  return b64urlEncode(`${toolKey}\n${version}`);
}

export function parseStackItemId(id: string): { toolKey: string; version: string } | null {
  if (typeof id !== 'string' || id.length === 0 || id.length > MAX_STACK_ITEM_ID) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(id)) return null;
  const text = b64urlDecode(id);
  if (text === null || b64urlEncode(text) !== id) return null;
  const nl = text.indexOf('\n');
  if (nl < 0) return null;
  const toolKey = text.slice(0, nl);
  const version = text.slice(nl + 1);
  if (parseToolId(toolKey) === null) return null;
  if (version !== '' && (version.length > MAX_VERSION_TEXT || !validVersionText(version))) return null;
  return { toolKey, version };
}
