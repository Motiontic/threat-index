import type { ParsedRecord, ParseResult } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { loadParser } from '../src/load';

// Shape of ossf/malicious-packages@a0f7bf4 (7 Dec 2026): placeholder files carry no `id` until one is allocated.
const placeholder = JSON.stringify({
  schema_version: '1.7.4',
  published: '2026-12-07T17:40:56Z',
  modified: '2026-12-07T17:41:03Z',
  aliases: ['GHSA-mcq4-v6wx-4hv3'],
  summary: 'Malware in 525ub_mw',
  affected: [{ package: { ecosystem: 'npm', name: '525ub_mw' }, versions: ['1.0.0'] }],
});
const PATH = 'osv/malicious/npm/525ub_mw/MAL-0000-ghsa-malware-e4b11d498f4396fa.json';

const parse = async (input: unknown) =>
  (await loadParser('osv-malicious')).parse(input) as ParseResult<ParsedRecord>;

describe('OpenSSF placeholder files', () => {
  it('a placeholder file with no id gives no records and does not throw', async () => {
    const out = await parse({ path: PATH, status: 'added', text: placeholder });
    expect(out.records).toEqual([]);
  });

  it('a non-placeholder file with no id still fails (only placeholders are skipped)', async () => {
    await expect(
      parse({ path: 'osv/malicious/npm/x/MAL-2026-1.json', status: 'added', text: placeholder }),
    ).rejects.toThrow(/missing or unsafe id/);
  });

  it('an allocated record is still kept', async () => {
    const text = JSON.stringify({ ...JSON.parse(placeholder), id: 'MAL-2026-12345' });
    const out = await parse({
      path: 'osv/malicious/npm/525ub_mw/MAL-2026-12345.json',
      status: 'added',
      text,
    });
    expect(out.records.some((r) => 'sourceId' in r && r.sourceId === 'MAL-2026-12345')).toBe(true);
  });

  it('a placeholder path whose document has an allocated id is kept', async () => {
    const text = JSON.stringify({ ...JSON.parse(placeholder), id: 'MAL-2026-777' });
    const out = await parse({ path: PATH, status: 'modified', text });
    expect(out.records.some((r) => 'sourceId' in r && r.sourceId === 'MAL-2026-777')).toBe(true);
  });
});
