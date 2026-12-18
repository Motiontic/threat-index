import { NVD_NOTICE } from '@ti/core/licence';
import { SOURCE_BY_ID } from '@ti/sources/registry';
import { describe, expect, it } from 'vitest';
import { fixture } from '../../../test/fixtures';
import { fetch as sinceFetch } from '../../patterns/src/since';
import { makeCtx, reply, route } from '../../patterns/test/helpers';
import { parseCpeDictionary, productName } from '../src/cpe-dictionary';
import { loadParser } from '../src/load';

const CHUNK = JSON.parse(fixture('cpe-dictionary', 'feed-chunk.json')) as { products: unknown[] };
const PAGE_TEXT = fixture('cpe-dictionary', 'api-page.json');
const PAGE = JSON.parse(PAGE_TEXT) as { products: unknown[] };
const API = 'https://services.nvd.nist.gov/rest/json/cpes/2.0';
const FEED = 'https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz';
const source = SOURCE_BY_ID.get('cpe-dictionary');
if (!source) throw new Error('no cpe-dictionary source');

const cpe = (over: Record<string, unknown>) => ({
  cpe: {
    deprecated: false,
    cpeName: 'cpe:2.3:a:acme:widget:1.2:*:*:*:*:*:*:*',
    cpeNameId: 'X',
    lastModified: '2026-01-01T00:00:00.000',
    created: '2026-01-01T00:00:00.000',
    titles: [{ title: 'Acme Widget 1.2', lang: 'en' }],
    ...over,
  },
});

describe('cpe-dictionary parser', () => {
  it('a real feed chunk: one record per product; a rename to another product; a title without its version skipped', () => {
    const out = parseCpeDictionary(CHUNK);
    expect(out.unknownFields).toEqual([]);
    expect(out.skipped).toBe(1); // adobe:dreamweaver:6.1 is titled "Adobe Dreamweaver MX"
    expect(out.records).toEqual([
      {
        source: 'cpe-dictionary',
        cpeKey: 'cpe:a:3com:3cdaemon',
        name: '3Com 3CDaemon',
        vendor: '3com',
        product: '3cdaemon',
        modified: '2011-01-12T14:35:43.723Z',
      },
      {
        // Two names of the product; the newer (1.0.2) wins, with its version removed.
        source: 'cpe-dictionary',
        cpeKey: 'cpe:h:3com:3crwe454g72',
        name: '3Com 3Com OfficeConnect Wireless11g Access Point 3CRWE454G72',
        vendor: '3com',
        product: '3crwe454g72',
        modified: '2011-01-12T14:36:06.693Z',
      },
      {
        source: 'cpe-dictionary',
        cpeKey: 'cpe:a:apache:open_for_business_project',
        name: 'Apache Software Foundation Open For Business Project (aka OFBiz)',
        vendor: 'apache',
        product: 'open_for_business_project',
        renamedTo: 'cpe:a:apache:ofbiz',
        modified: '2019-07-17T17:46:41.163Z',
      },
      {
        source: 'cpe-dictionary',
        cpeKey: 'cpe:a:apache:ofbiz',
        name: 'Apache Software Foundation OFBiz',
        vendor: 'apache',
        product: 'ofbiz',
        modified: '2014-08-22T16:49:11.160Z',
      },
    ]);
  });

  it('a real API page: a deprecation inside the same product is not a rename', () => {
    expect(parseCpeDictionary(PAGE)).toEqual({
      records: [
        {
          source: 'cpe-dictionary',
          cpeKey: 'cpe:a:microsoft:.net_sdk',
          name: 'Microsoft .NET SDK',
          vendor: 'microsoft',
          product: '.net_sdk',
          modified: '2026-12-16T20:02:01.850Z',
        },
      ],
      unknownFields: [],
      skipped: 0,
    });
  });

  it('productName: the version as a word, case and underscores ignored; otherwise null', () => {
    expect(productName('Acme Widget', '-')).toBe('Acme Widget');
    expect(productName('Acme Widget 2.0', '2.0')).toBe('Acme Widget');
    expect(productName('Adobe JRun 4.0 build 61650', '4.0_build_61650')).toBe('Adobe JRun');
    expect(productName('3Com AP 1.03.07A', '1.03.07a')).toBe('3Com AP');
    expect(productName('Acme Widget 2.0 Update 3', '2.0')).toBe('Acme Widget');
    expect(productName('Acme Widget 2.01', '2.0')).toBeNull();
    expect(productName('Adobe Dreamweaver MX', '6.1')).toBeNull();
    expect(productName('2.0', '2.0')).toBeNull();
  });

  it('skips names that cannot be keyed, dated or named; a split into two products is not a rename', () => {
    const out = parseCpeDictionary({
      products: [
        cpe({ cpeName: 'cpe:2.3:a:*:widget:1.2:*:*:*:*:*:*:*' }),
        cpe({ lastModified: 'yesterday' }),
        cpe({ titles: [{ title: 'Widget', lang: 'fr' }] }),
        { nope: true },
        cpe({
          cpeName: 'cpe:2.3:a:acme:gadget:-:*:*:*:*:*:*:*',
          titles: [{ title: 'Acme Gadget', lang: 'en' }],
          deprecated: true,
          deprecatedBy: [
            { cpeName: 'cpe:2.3:a:acme:gadget_pro:-:*:*:*:*:*:*:*' },
            { cpeName: 'cpe:2.3:a:acme:gadget_lite:-:*:*:*:*:*:*:*' },
          ],
          newField: 1,
        }),
      ],
    });
    expect(out.skipped).toBe(4);
    expect(out.unknownFields).toEqual(['newField']);
    expect(out.records).toEqual([
      {
        source: 'cpe-dictionary',
        cpeKey: 'cpe:a:acme:gadget',
        name: 'Acme Gadget',
        vendor: 'acme',
        product: 'gadget',
        modified: '2026-01-01T00:00:00.000Z',
      },
    ]);
  });

  it('refuses input that is not a CPE document', () => {
    expect(() => parseCpeDictionary([])).toThrow(/products array/);
    expect(() => parseCpeDictionary({ vulnerabilities: [] })).toThrow(/products array/);
  });

  it('wiring: loadParser, the since pull and the NVD notice', async () => {
    expect((await loadParser('cpe-dictionary')).parse(PAGE)).toMatchObject({ unknownFields: [] });
    expect(source.parser).toBe('cpe-dictionary');
    expect(source.licence).toBe('on');
    expect(source.credit).toBe(NVD_NOTICE);
    expect(source.pull?.since).toMatchObject({
      url: API,
      itemsPath: 'products',
      idPath: 'cpe.cpeNameId',
      firstLoad: { url: FEED },
      auth: { header: 'apiKey', credential: 'nvd' },
    });
  });
});

describe('cpe-dictionary through the since pattern', () => {
  const NOW = new Date('2026-12-18T09:00:00.000Z');

  it('a first run hands the feed to the first-load job; the cursor starts a day back', async () => {
    const h = makeCtx({ source, now: NOW, routes: [] });
    const r = await sinceFetch(h.ctx);
    expect(r.heavy).toMatchObject({ kind: 'first-load', sourceId: 'cpe-dictionary', url: FEED });
    expect(r.nextCursor).toEqual({ kind: 'timestamp', value: '2026-12-17T09:00:00.000Z' });
    expect(h.requests).toHaveLength(0);
  });

  it('a daily window: one item per CPE name, each parsed to its product', async () => {
    const cursor = { kind: 'timestamp' as const, value: '2026-12-16T00:00:00.000Z' };
    const h = makeCtx({
      source,
      cursor,
      now: NOW,
      routes: [
        route(
          /^https:\/\/services\.nvd\.nist\.gov\/rest\/json\/cpes\/2\.0\?/,
          reply(PAGE_TEXT, 200, { 'content-type': 'application/json' }),
        ),
      ],
    });
    const r = await sinceFetch(h.ctx);
    expect(r.items).toHaveLength(3);
    // totalResults is the real 1,388, so the window carries on from offset 3.
    expect(r.more).toBe(true);
    expect(JSON.parse(r.nextCursor?.value ?? 'null')).toEqual({
      start: '2026-12-16T00:00:00.000Z',
      end: NOW.toISOString(),
      offset: 3,
    });
    const parsed = r.items.map((i) => parseCpeDictionary(i.body).records);
    expect(parsed.every((recs) => recs.length === 1 && recs[0]?.cpeKey === 'cpe:a:microsoft:.net_sdk')).toBe(
      true,
    );
  });
});
