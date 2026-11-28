import type { AdvisoryRecord, ParsedRecord, ParseResult } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { loadParser } from '../src/load';

const doc = (id: string, db: object = {}) =>
  JSON.stringify({
    id,
    modified: '2026-01-01T00:00:00Z',
    aliases: ['CVE-2018-1'],
    database_specific: { github_reviewed: true, ...db },
    affected: [
      {
        package: { ecosystem: 'npm', name: 'event-stream' },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.0.0' }] }],
      },
    ],
  });
const adv = async (parser: string, input: string) =>
  ((await loadParser(parser)).parse(input) as ParseResult<ParsedRecord>).records.find(
    (r) => 'sourceId' in r,
  ) as AdvisoryRecord;

describe('the malicious flag', () => {
  it('is true for a GHSA record with CWE-506', async () => {
    const a = await adv('osv-ghsa', doc('GHSA-mh6f-8j2x-4483', { cwe_ids: ['CWE-506'] }));
    expect(a.malicious).toBe(true);
  });
  it('is true for a MAL- record and for the OpenSSF source', async () => {
    const a = await adv('osv-malicious', doc('MAL-2026-1'));
    expect(a.source).toBe('openssf-malicious-packages');
    expect(a.malicious).toBe(true);
  });
  it('is false for CWE-79 and other CWEs', async () => {
    expect(
      (await adv('osv-ghsa', doc('GHSA-aaaa-bbbb-cccc', { cwe_ids: ['CWE-79'] }))).malicious,
    ).toBeUndefined();
    expect(
      (await adv('osv-ghsa', doc('GHSA-aaaa-bbbb-cccd', { cwe_ids: ['CWE-507'] }))).malicious,
    ).toBeUndefined();
  });
});
