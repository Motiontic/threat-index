import type { CpeProductRecord } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { recordKind } from '../kinds';
import { link } from '../link';
import { makeFake } from '../testing/fake-deps';
import { CPE_PRODUCT_COLUMNS, cpeProductRows } from './cpe-product';

const AT = '2026-12-18T00:00:00.000Z';
const rec = (over: Partial<CpeProductRecord> = {}): CpeProductRecord => ({
  source: 'cpe-dictionary',
  cpeKey: 'cpe:a:apache:ofbiz',
  name: 'Apache Software Foundation OFBiz',
  vendor: 'apache',
  product: 'ofbiz',
  modified: '2014-08-22T16:49:11.160Z',
  ...over,
});

describe('cpeProductRows', () => {
  it('writes every column, in migration order, with the fetch time', () => {
    const [r] = cpeProductRows([rec()], AT);
    expect(Object.keys(r?.row ?? {})).toEqual([...CPE_PRODUCT_COLUMNS]);
    expect(r).toEqual({
      table: 'cpe_products',
      op: 'upsert',
      row: {
        key: 'cpe:a:apache:ofbiz',
        name: 'Apache Software Foundation OFBiz',
        vendor: 'apache',
        product: 'ofbiz',
        renamed_to: null,
        modified: '2014-08-22T16:49:11.160Z',
        fetched_at: AT,
      },
    });
  });

  it('keeps the newest record per product, sorted by key', () => {
    const rows = cpeProductRows(
      [
        rec({ name: 'Old', modified: '2014-01-01T00:00:00.000Z' }),
        rec({ cpeKey: 'cpe:a:acme:widget', vendor: 'acme', product: 'widget', name: 'Acme Widget' }),
        rec({ name: 'New', modified: '2015-01-01T00:00:00.000Z' }),
      ],
      AT,
    );
    expect(rows.map((r) => [r.row.key, r.row.name])).toEqual([
      ['cpe:a:acme:widget', 'Acme Widget'],
      ['cpe:a:apache:ofbiz', 'New'],
    ]);
  });

  it('drops bad keys, names and dates; keeps a rename only to another CPE product', () => {
    const rows = cpeProductRows(
      [
        rec({ cpeKey: 'apache/ofbiz' }),
        rec({ cpeKey: 'cpe:x:apache:ofbiz' }),
        rec({ name: ' ' }),
        rec({ name: 'x'.repeat(121) }),
        rec({ modified: 'soon' }),
        rec({
          cpeKey: 'cpe:a:apache:open_for_business_project',
          product: 'open_for_business_project',
          renamedTo: 'cpe:a:apache:ofbiz',
        }),
        rec({ cpeKey: 'cpe:a:acme:a', vendor: 'acme', product: 'a', renamedTo: 'cpe:a:acme:a' }),
        rec({ cpeKey: 'cpe:a:acme:b', vendor: 'acme', product: 'b', renamedTo: 'acme/c' }),
      ],
      AT,
    );
    expect(rows.map((r) => [r.row.key, r.row.renamed_to])).toEqual([
      ['cpe:a:acme:a', null],
      ['cpe:a:acme:b', null],
      ['cpe:a:apache:open_for_business_project', 'cpe:a:apache:ofbiz'],
    ]);
  });
});

describe('link with CPE products', () => {
  it('is its own record kind and reaches cpe_products, hot or cold, with no reads', async () => {
    expect(recordKind(rec())).toBe('cpe-product');
    const fake = makeFake();
    const out = await link([rec()], fake.deps);
    expect(out.rows).toHaveLength(1);
    expect(out.rows[0]?.table).toBe('cpe_products');
    expect(out.skipped).toBe(0);
    expect(fake.reads).toEqual([]);
    fake.apply(out.rows);
    expect(fake.pkg.cpe_products.size).toBe(1);
  });
});
