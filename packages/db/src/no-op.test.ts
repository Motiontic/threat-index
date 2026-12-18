import type { InboxRow } from '@ti/core/inbox';
import { describe, expect, it } from 'vitest';
import { dropNoOpRows, dropNoOps, noOpReads, VERSION_CHECKED } from './no-op';
import { TABLES } from './table-info';

const adp = (key: string, modified: string): InboxRow => ({
  table: 'vulnrichment',
  op: 'upsert',
  row: { key, exploitation: 'none', cwe: '[]', modified, fetched_at: '2026-12-18T06:05:00.000Z' },
});
const range = (name: string, fixed: string | null, range_no = 0): InboxRow => ({
  table: 'affected',
  op: 'upsert',
  row: {
    ecosystem: 'Ubuntu:22.04:LTS',
    name,
    source: 'ubuntu',
    source_id: 'UBUNTU-CVE-2023-51714',
    range_no,
    vuln_key: 'CVE-2023-51714',
    range_type: 'ECOSYSTEM',
    introduced: '0',
    fixed,
    last_affected: null,
    versions: null,
  },
});

describe('VERSION_CHECKED', () => {
  it('lists only tables whose version alone decides the upsert (rule newer, no guard, no raise-on-tie)', () => {
    for (const t of VERSION_CHECKED) {
      const info = TABLES.get(t);
      expect(info?.rule, t).toBe('newer');
      expect(info?.guard, t).toBeUndefined();
      expect(info?.raiseOnTie, t).toBeUndefined();
    }
  });
});

describe('dropNoOps', () => {
  it('drops an ADP row whose stored version is the same or newer, keeps a newer or new one', () => {
    const rows = [
      adp('CVE-2024-1', '2026-01-01T00:00:00Z'),
      adp('CVE-2024-2', '2026-01-01T00:00:00Z'),
      adp('CVE-2024-3', '2026-02-01T00:00:00Z'),
      adp('CVE-2024-4', '2026-01-01T00:00:00Z'),
    ];
    const stored = {
      vulnrichment: [
        { key: 'CVE-2024-1', modified: '2026-01-01T00:00:00Z' },
        { key: 'CVE-2024-2', modified: '2026-03-01T00:00:00Z' },
        { key: 'CVE-2024-3', modified: '2026-01-01T00:00:00Z' },
      ],
    };
    const out = dropNoOps(rows, stored);
    expect(out.rows.map((r) => r.row.key)).toEqual(['CVE-2024-3', 'CVE-2024-4']);
    expect(out.dropped).toEqual({ vulnrichment: 2 });
  });

  it('drops an affected row equal to the stored one, keeps a changed or new one', () => {
    const stored = { affected: [range('qtbase', null).row, range('qt6-base', null).row] };
    const rows = [range('qtbase', null), range('qt6-base', '6.2.4+esm3'), range('qt6-base', null, 1)];
    const out = dropNoOps(rows, stored);
    expect(out.rows.map((r) => `${r.row.name}:${r.row.range_no}`)).toEqual(['qt6-base:0', 'qt6-base:1']);
    expect(out.dropped).toEqual({ affected: 1 });
  });

  it('never drops a delete, or a row of a table it does not check', () => {
    const del: InboxRow = { table: 'vulnrichment', op: 'delete', row: { key: 'CVE-2024-1' } };
    const vuln: InboxRow = { table: 'vulns', op: 'upsert', row: { key: 'CVE-2024-1', modified: '2000' } };
    const stored = {
      vulnrichment: [{ key: 'CVE-2024-1', modified: '2099' }],
      vulns: [{ key: 'CVE-2024-1', modified: '2099' }],
    };
    expect(dropNoOps([del, vuln], stored).rows).toEqual([del, vuln]);
  });

  it('keeps every copy of a key the chunk carries twice, even one equal to the stored row', () => {
    // Rows apply in order: dropping the second copy (equal to D1) would leave the first copy's change in place.
    const stored = {
      affected: [range('qt6-base', null).row],
      vulnrichment: [{ key: 'CVE-2024-1', modified: '2026' }],
    };
    const rows = [
      range('qt6-base', '6.2.4+esm3'),
      range('qt6-base', null),
      adp('CVE-2024-1', '2027'),
      adp('CVE-2024-1', '2026'),
    ];
    expect(dropNoOps(rows, stored)).toEqual({ rows, dropped: {} });
  });

  it('keeps an upsert whose key or record the chunk also deletes', () => {
    const stored = {
      affected: [range('qt6-base', null).row],
      vulnrichment: [{ key: 'CVE-2024-1', modified: '2026' }],
    };
    const rangeDel: InboxRow = {
      table: 'affected',
      op: 'delete',
      row: { source: 'ubuntu', source_id: 'UBUNTU-CVE-2023-51714' },
    };
    const adpDel: InboxRow = { table: 'vulnrichment', op: 'delete', row: { key: 'CVE-2024-1' } };
    const rows = [rangeDel, range('qt6-base', null), adpDel, adp('CVE-2024-1', '2026')];
    expect(dropNoOps(rows, stored)).toEqual({ rows, dropped: {} });
  });

  it('keeps every row when nothing is stored', () => {
    const rows = [adp('CVE-2024-1', '2026'), range('a', null)];
    expect(dropNoOps(rows, {})).toEqual({ rows, dropped: {} });
  });
});

describe('noOpReads', () => {
  it('reads ADP versions by key, 100 keys a statement, and affected rows by record', () => {
    const rows = [
      ...Array.from({ length: 250 }, (_, i) => adp(`CVE-2024-${i}`, '2026')),
      range('a', null),
      range('b', null),
    ];
    const reads = noOpReads(rows);
    expect(reads.map((r) => [r.table, r.params.length])).toEqual([
      ['vulnrichment', 100],
      ['vulnrichment', 100],
      ['vulnrichment', 50],
      ['affected', 2],
    ]);
    expect(reads[0]?.sql).toMatch(/^SELECT key, modified FROM vulnrichment WHERE \(key\) IN \(VALUES \(\?\)/);
    expect(reads[3]?.sql).toBe('SELECT * FROM affected WHERE (source, source_id) IN (VALUES (?, ?))');
    for (const r of reads) expect(r.params.length).toBeLessThanOrEqual(100);
  });
  it('reads nothing for a chunk with no checked upserts', () => {
    expect(noOpReads([{ table: 'vulns', op: 'upsert', row: { key: 'x' } }])).toEqual([]);
  });
});

describe('dropNoOpRows', () => {
  /** A D1 stand-in that answers each prepared statement from `answer`. */
  const fakeDb = (answer: (sql: string, params: unknown[]) => Record<string, unknown>[]) => {
    const seen: string[] = [];
    const db = {
      prepare: (sql: string) => ({
        bind: (...params: unknown[]) => ({ sql, params }),
      }),
      batch: async (stmts: { sql: string; params: unknown[] }[]) =>
        stmts.map((s) => {
          seen.push(s.sql);
          return { results: answer(s.sql, s.params) };
        }),
    } as unknown as D1Database;
    return { db, seen };
  };

  it('reads once per database and drops what is stored', async () => {
    const vulns = fakeDb((_sql, params) => params.map((key) => ({ key, modified: '2026' })));
    const adv = fakeDb(() => [range('a', null).row]);
    const rows = [adp('CVE-2024-1', '2026'), range('a', null), range('b', null)];
    const out = await dropNoOpRows({ ti_vulns: vulns.db, ti_advisories: adv.db }, rows);
    expect(out.rows.map((r) => r.row.name ?? r.row.key)).toEqual(['b']);
    expect(out.dropped).toEqual({ vulnrichment: 1, affected: 1 });
    expect(vulns.seen).toHaveLength(1);
    expect(adv.seen).toHaveLength(1);
  });

  it('writes every row when a database binding is missing', async () => {
    const rows = [adp('CVE-2024-1', '2026')];
    expect(await dropNoOpRows({}, rows)).toEqual({ rows, dropped: {} });
  });
});
