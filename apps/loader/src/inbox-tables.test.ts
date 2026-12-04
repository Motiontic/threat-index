import type { InboxRow } from '@ti/core/inbox';
import { planWrites } from '@ti/db/plan';
import { expect, it } from 'vitest';
import { AFFECTED_KEY, ROW_COST } from '../../../packages/linker/src/affected';
import { readChunk } from './chunk';
import { INBOX_TABLES } from './inbox-tables';

const affected = (n: number): Record<string, unknown> => ({
  ecosystem: 'npm',
  name: 'a',
  source: 'github-advisory-db',
  source_id: 'GHSA-aaaa-bbbb-cccc',
  range_no: n,
  vuln_key: 'CVE-2026-1',
  range_type: 'ECOSYSTEM',
  introduced: '0',
  fixed: '1.0.0',
  last_affected: null,
  versions: null,
});
const advisory = {
  source: 'github-advisory-db',
  source_id: 'GHSA-aaaa-bbbb-cccc',
  vuln_key: 'CVE-2026-1',
  status: 'active',
  summary: 's',
  severity: null,
  reviewed: 1,
  url: null,
  published: null,
  modified: '2026-01-01T00:00:00.000Z',
  malicious: 1,
};
const rows: InboxRow[] = [
  { table: 'affected', op: 'upsert', row: affected(0) },
  { table: 'affected', op: 'upsert', row: affected(1) },
  {
    table: 'affected',
    op: 'delete',
    row: Object.fromEntries(AFFECTED_KEY.map((c) => [c, affected(2)[c]])),
  },
  { table: 'package_advisories', op: 'upsert', row: advisory },
];

it('the loader allows both package tables', () => {
  expect(INBOX_TABLES.has('affected')).toBe(true);
  expect(INBOX_TABLES.has('package_advisories')).toBe(true);
});

it('a package chunk passes readChunk and planWrites, at 4 and 2 units per row', async () => {
  const stream = new Blob([rows.map((r) => JSON.stringify(r)).join('\n')])
    .stream()
    .pipeThrough(new CompressionStream('gzip'));
  const body = new Uint8Array(await new Response(stream).arrayBuffer());
  const read = await readChunk(
    { size: body.length, body: new Response(body).body as ReadableStream<Uint8Array> },
    rows.length,
  );
  expect(read).toEqual(rows);
  const plan = planWrites(read);
  expect(plan.rows).toBe(4);
  expect(plan.cost).toBe(3 * ROW_COST.affected + ROW_COST.package_advisories);
  expect(plan.cost).toBe(14);
});

it('the malicious column is written by the package_advisories upsert', () => {
  const plan = planWrites(rows);
  const sql = JSON.stringify(plan);
  expect(sql).toContain('malicious');
});

it('the loader allows the four software-registry tables and neither stack table', () => {
  for (const t of ['tools', 'tool_names', 'tool_vulns', 'tool_terms'])
    expect(INBOX_TABLES.has(t), t).toBe(true);
  for (const t of ['stack_items', 'stack_events']) expect(INBOX_TABLES.has(t), t).toBe(false);
});

// protects=only fix_refs crosses the inbox; fix_commits is derived by the loader (SPEC fix-commits AC7);
// fails_when=fix_commits is allowed or fix_refs costs differ from ROW_COST; no_claim=the Workers write itself.
it('the loader allows fix_refs, never fix_commits, and fix_refs costs ROW_COST.fix_refs', () => {
  expect(INBOX_TABLES.has('fix_refs')).toBe(true);
  expect(INBOX_TABLES.has('fix_commits')).toBe(false);
  const rows: InboxRow[] = [
    {
      table: 'fix_refs',
      op: 'upsert',
      row: {
        source: 'osv',
        source_id: 'PYSEC-1',
        repo: 'https://github.com/o/r',
        ref: 'a'.repeat(40),
        vuln_key: 'CVE-2026-1',
        kind: 'git_range',
        ecosystem: 'PyPI',
        published: null,
        record_modified: '2026-01-01T00:00:00Z',
      },
    },
  ];
  expect(planWrites(rows).cost).toBe(ROW_COST.fix_refs);
});
