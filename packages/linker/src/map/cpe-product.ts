import type { InboxRow } from '@ti/core/inbox';
import { parseNameKey } from '@ti/core/tools';
import type { CpeProductRecord } from '@ti/core/types';
import { isoDate, text } from '../clean';

/** The `cpe_products` columns, in migration order (advisories 0009). */
export const CPE_PRODUCT_COLUMNS: readonly string[] = [
  'key',
  'name',
  'vendor',
  'product',
  'renamed_to',
  'modified',
  'fetched_at',
];
export const CPE_PRODUCT_KEY: readonly string[] = ['key'];

const MAX_TEXT = 120;
/** A `cpe:` name key that `parseNameKey` reads back to itself. */
const cpeKey = (v: unknown): string | null =>
  typeof v === 'string' && parseNameKey(v)?.via === 'cpe' ? v : null;
const short = (v: unknown): string | null => {
  const t = text(v);
  return t && t.length <= MAX_TEXT ? t : null;
};

/**
 * One `cpe_products` row per product, hot or cold: the newest record wins within a call, and the writer's `newer`
 * rule on `modified` (the CPE name's lastModified) decides against the stored row. A record with a bad key, name
 * or date is dropped, never stored; a rename target that is not a CPE name key, or is the product itself, is left
 * out.
 */
export function cpeProductRows(records: readonly CpeProductRecord[], fetchedAt: string): InboxRow[] {
  const newest = new Map<string, { r: CpeProductRecord; modified: string }>();
  for (const r of records) {
    const key = cpeKey(r.cpeKey);
    const modified = isoDate(r.modified);
    if (!key || !modified || !short(r.name) || !short(r.vendor) || !short(r.product)) continue;
    const have = newest.get(key);
    if (!have || modified >= have.modified) newest.set(key, { r, modified });
  }
  return [...newest.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, { r, modified }]) => {
      const renamed = cpeKey(r.renamedTo);
      return {
        table: 'cpe_products',
        op: 'upsert',
        row: {
          key,
          name: short(r.name),
          vendor: short(r.vendor),
          product: short(r.product),
          renamed_to: renamed && renamed !== key ? renamed : null,
          modified,
          fetched_at: fetchedAt,
        },
      };
    });
}
