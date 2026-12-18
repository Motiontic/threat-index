import { cpeFields, cpeNameKey } from '@ti/core/tools';
import type { CpeProductRecord, ParseResult } from '@ti/core/types';

/**
 * NVD CPE dictionary (CPE API 2.0 `products[]`, and each chunk of the `nvdcpe-2.0.tar.gz` feed, which has the same
 * shape). Folds CPE names to products: one record per `cpe:<part>:<vendor>:<product>`, the newest name of the
 * product in this document winning. The product name is that name's English title with the version removed:
 * "Apache Log4j 2.17.0" → "Apache Log4j". A title that does not carry the version as a word ("Adobe Dreamweaver MX"
 * for 6.1) gives no name and the CPE name is skipped, never guessed. No Node-only imports.
 */

export const MAX_CPE_PRODUCTS = 250_000;
const NAME_MAX = 120;
const SOURCE = 'cpe-dictionary';

const KNOWN = new Set([
  'deprecated',
  'cpeName',
  'cpeNameId',
  'lastModified',
  'created',
  'titles',
  'refs',
  'deprecatedBy',
  'deprecates',
]);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

/** NVD writes `2026-12-16T19:40:12.130` (UTC, no zone). */
function isoOf(v: unknown): string | null {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(v)) return null;
  const d = new Date(/[zZ]|[+-]\d{2}:?\d{2}$/.test(v) ? v : `${v}Z`);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function englishTitle(titles: unknown): string | null {
  if (!Array.isArray(titles)) return null;
  for (const t of titles) {
    if (isObj(t) && t.lang === 'en' && typeof t.title === 'string') {
      const s = t.title.replace(/\s+/g, ' ').trim();
      if (s) return s;
    }
  }
  return null;
}

/**
 * The title with the version (and what follows it) removed. The version must appear as its own word, compared
 * case-insensitively with `_` read as a space. Null when it does not, or nothing is left.
 */
export function productName(title: string, version: string): string | null {
  if (version === '' || version === '*' || version === '-') return clean(title);
  const v = ` ${version.toLowerCase().replace(/_/g, ' ')}`;
  const t = title.toLowerCase();
  for (let at = t.indexOf(v); at > 0; at = t.indexOf(v, at + 1)) {
    const after = t[at + v.length];
    if (after === undefined || after === ' ') return clean(title.slice(0, at));
  }
  return null;
}

function clean(s: string): string | null {
  const out = s.replace(/[\s,:;-]+$/, '').trim();
  return out.length >= 2 && out.length <= NAME_MAX ? out : null;
}

export function parseCpeDictionary(input: unknown): ParseResult<CpeProductRecord> & { skipped: number } {
  if (!isObj(input) || !Array.isArray(input.products))
    throw new Error('cpe-dictionary: input must be a CPE API document with a products array');
  const products = input.products as unknown[];
  if (products.length > MAX_CPE_PRODUCTS)
    throw new Error(`cpe-dictionary: more than ${MAX_CPE_PRODUCTS} CPE names in one document`);

  const unknown = new Set<string>();
  const newest = new Map<string, CpeProductRecord>();
  let skipped = 0;
  for (const p of products) {
    const cpe = isObj(p) && isObj(p.cpe) ? p.cpe : null;
    if (!cpe) {
      skipped++;
      continue;
    }
    for (const k of Object.keys(cpe)) if (!KNOWN.has(k)) unknown.add(k);
    const name = typeof cpe.cpeName === 'string' ? cpe.cpeName : '';
    const key = cpeNameKey(name);
    const fields = key ? cpeFields(name) : null;
    const title = englishTitle(cpe.titles);
    const modified = isoOf(cpe.lastModified);
    const product = fields && title ? productName(title, fields[5] ?? '') : null;
    if (!key || !fields || !product || !modified) {
      skipped++;
      continue;
    }
    let renamedTo: string | undefined;
    if (cpe.deprecated === true && Array.isArray(cpe.deprecatedBy)) {
      const targets = new Set(
        cpe.deprecatedBy
          .map((d) => (isObj(d) && typeof d.cpeName === 'string' ? cpeNameKey(d.cpeName) : null))
          .filter((k): k is string => k !== null && k !== key),
      );
      // Only one other product: a split into several products is not a rename.
      if (targets.size === 1) renamedTo = [...targets][0];
    }
    const record: CpeProductRecord = {
      source: SOURCE,
      cpeKey: key,
      name: product,
      vendor: fields[3] as string,
      product: fields[4] as string,
      ...(renamedTo ? { renamedTo } : {}),
      modified,
    };
    const have = newest.get(key);
    if (!have || modified >= have.modified) newest.set(key, record);
  }
  return { records: [...newest.values()], unknownFields: [...unknown].sort(), skipped };
}

export const parse = (input: unknown) => parseCpeDictionary(input);
