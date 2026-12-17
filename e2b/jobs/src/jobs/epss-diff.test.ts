import { gunzipSync } from 'node:zlib';
import { inboxChunkKey, inboxManifestKey } from '@ti/core/inbox';
import { describe, expect, it } from 'vitest';
import { fixture } from '../../../../test/fixtures';
import { fakeApi, fakeCtx, fakeFetch, gz, JOB_ID, job, noSleep } from '../test-support.ts';
import {
  EPSS_BACKFILL_DAYS,
  EPSS_STATE_KEY,
  EPSS_URL,
  type EpssRow,
  epssDayUrl,
  run as epssDiff,
  parseEpss,
  planEpssWrites,
  type StoredEpss,
} from './epss-diff.ts';

const NOW = new Date('2026-11-23T10:00:00Z');
const deps = { duckdb: () => null, sleep: noSleep, now: () => NOW };
const lines = (b: Uint8Array | undefined) =>
  b
    ? new TextDecoder()
        .decode(gunzipSync(b))
        .split('\n')
        .filter(Boolean)
        .map((l) => JSON.parse(l) as { table: string; op: string; row: Record<string, unknown> })
    : [];
function inbox(api: ReturnType<typeof fakeApi>) {
  const m = JSON.parse(new TextDecoder().decode(api.store.get(inboxManifestKey(JOB_ID)))) as {
    chunks: unknown[];
  };
  return m.chunks.flatMap((_, n) => lines(api.store.get(inboxChunkKey(JOB_ID, n))));
}

const row = (cve: string, epss: number, percentile: number, day: string): EpssRow => ({
  cve,
  epss,
  percentile,
  model_version: 'v2025.03.14',
  score_date: `${day}T12:00:00Z`,
});
const stored = (epss: number, pct: number, day: string): StoredEpss => ({
  epss,
  pct,
  model: 'v2025.03.14',
  modified: `${day}T12:00:00Z`,
});

describe('planEpssWrites', () => {
  it('writes moved and new CVEs, and records the value each replaces under its own day', () => {
    const s = new Map([
      ['CVE-2024-0001', stored(0.0481, 0.5, '2026-11-01')],
      ['CVE-2024-0002', stored(0.3, 0.9, '2026-11-01')],
    ]);
    const w = planEpssWrites(s, [
      {
        day: '2026-11-02',
        rows: [
          row('CVE-2024-0001', 0.0483, 0.5, '2026-11-02'), // 4.8% → 4.8%: not written
          row('CVE-2024-0002', 0.31, 0.9, '2026-11-02'), // 30% → 31%
          row('CVE-2024-0003', 0.001, 0.1, '2026-11-02'), // new
        ],
      },
      { day: '2026-11-03', rows: [row('CVE-2024-0001', 0.0487, 0.5, '2026-11-03')] }, // drift reaches 4.9%
    ]);
    expect([...w.current.keys()].sort()).toEqual(['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003']);
    expect(w.current.get('CVE-2024-0001')?.modified).toBe('2026-11-03T12:00:00Z');
    expect(w.history.map((h) => h.row)).toEqual([
      { key: 'CVE-2024-0002', day: '2026-11-01', epss: 0.3, pct: 0.9, model: 'v2025.03.14' },
      { key: 'CVE-2024-0001', day: '2026-11-01', epss: 0.0481, pct: 0.5, model: 'v2025.03.14' },
    ]);
  });

  it('never goes back in time, so a rerun of a stored day writes nothing', () => {
    const s = new Map([['CVE-2024-0002', stored(0.31, 0.9, '2026-11-02')]]);
    const w = planEpssWrites(s, [
      { day: '2026-11-02', rows: [row('CVE-2024-0002', 0.31, 0.9, '2026-11-02')] },
    ]);
    expect(w.current.size).toBe(0);
    const older = planEpssWrites(s, [
      { day: '2026-11-01', rows: [row('CVE-2024-0002', 0.9, 0.99, '2026-11-01')] },
    ]);
    expect(older.current.size).toBe(0);
    expect(older.history).toEqual([]);
  });
});

describe('epss-diff scores', () => {
  const today = () => new Response(gz(fixture('epss', 'today.csv')));

  it('first run: backfills from the dated files, then writes every CVE and the day row', async () => {
    const api = fakeApi();
    const { ctx, logs } = fakeCtx(api);
    // One dated file is served (the day before); the other backfill days are missing and skipped.
    const fetchFn = fakeFetch({
      [EPSS_URL]: today,
      [epssDayUrl('2026-11-21')]: () => new Response(gz(fixture('epss', 'yesterday.csv'))),
    });
    await epssDiff(job({ kind: 'epss-diff', sourceId: 'epss' }), ctx, { ...deps, fetch: fetchFn });
    expect(fetchFn.calls.filter((u) => u !== EPSS_URL)).toHaveLength(EPSS_BACKFILL_DAYS * 4 - 3); // 3 retries each, 1 served
    const rows = inbox(api);
    const current = rows.filter((r) => r.table === 'epss');
    expect(current).toHaveLength(10);
    expect(current[0]?.row).toEqual({
      key: 'CVE-2024-0001',
      epss: 0.02,
      pct: 0.6,
      model: 'v2025.03.14',
      modified: '2026-11-22T12:55:00Z',
      fetched_at: NOW.toISOString(),
      job_id: JOB_ID,
    });
    // History holds yesterday's values that today's replaced, never today's.
    const history = rows.filter((r) => r.table === 'epss_history');
    expect(history.length).toBeGreaterThan(0);
    expect(history.every((h) => h.row.day === '2026-11-21')).toBe(true);
    expect(history.find((h) => h.row.key === 'CVE-2024-0001')?.row).toMatchObject({ epss: 0.005, pct: 0.4 });
    // The day row is last and counts the upstream lines.
    expect(rows.at(-1)).toMatchObject({
      table: 'epss_days',
      row: { day: '2026-11-22', upstream_rows: 10, bad_rows: 0, written: current.length + history.length },
    });
    expect(logs.some((l) => l.msg === 'backfill read' && l.extra?.days === 1)).toBe(true);
  });

  it('backfills once: a later run with nothing loaded yet (loader behind) finds the marker and does not backfill', async () => {
    const api = fakeApi();
    const { ctx, logs } = fakeCtx(api);
    const first = fakeFetch({ [EPSS_URL]: today });
    await epssDiff(job({ kind: 'epss-diff', sourceId: 'epss' }), ctx, { ...deps, fetch: first });
    expect(api.store.has(EPSS_STATE_KEY)).toBe(true);
    const again = fakeFetch({ [EPSS_URL]: today });
    await epssDiff(job({ kind: 'epss-diff', sourceId: 'epss' }), ctx, { ...deps, fetch: again });
    expect(again.calls).toEqual([EPSS_URL]);
    expect(logs.some((l) => l.msg.startsWith('no stored scores yet'))).toBe(true);
  });

  it('a CVE only a backfill day scored gets no current row and no history', async () => {
    const csv = (day: string, body: string) =>
      `#model_version:v2025.03.14,score_date:${day}T12:00:00Z\ncve,epss,percentile\n${body}`;
    const api = fakeApi();
    const { ctx } = fakeCtx(api);
    const fetchFn = fakeFetch({
      [EPSS_URL]: () => new Response(gz(csv('2026-11-22', 'CVE-2024-0001,0.5,0.9\n'))),
      [epssDayUrl('2026-11-20')]: () =>
        new Response(gz(csv('2026-11-20', 'CVE-2024-0001,0.1,0.5\nCVE-2024-7777,0.3,0.8\n'))),
      [epssDayUrl('2026-11-21')]: () => new Response(gz(csv('2026-11-21', 'CVE-2024-0001,0.2,0.6\n'))),
    });
    await epssDiff(job({ kind: 'epss-diff', sourceId: 'epss' }), ctx, { ...deps, fetch: fetchFn });
    const rows = inbox(api);
    expect(rows.filter((r) => r.table === 'epss').map((r) => r.row.key)).toEqual(['CVE-2024-0001']);
    expect(
      rows
        .filter((r) => r.table === 'epss_history')
        .map((r) => [r.row.key, r.row.day, r.row.epss])
        .sort(),
    ).toEqual([
      ['CVE-2024-0001', '2026-11-20', 0.1],
      ['CVE-2024-0001', '2026-11-21', 0.2],
    ]);
  });

  it('later run: writes only moved CVEs, no backfill, and deletes a CVE FIRST stopped scoring', async () => {
    const api = fakeApi({
      epss: [
        // Same shown value as today's 2%: not written.
        {
          key: 'CVE-2024-0001',
          epss: 0.0201,
          pct: 0.6,
          model: 'v2025.03.14',
          modified: '2026-11-21T12:55:00Z',
        },
        // Gone from today's file.
        { key: 'CVE-2024-0999', epss: 0.5, pct: 0.9, model: 'v2025.03.14', modified: '2026-11-21T12:55:00Z' },
        ...Array.from({ length: 200 }, (_, i) => ({
          key: `CVE-2020-${String(1000 + i)}`,
          epss: 0.01,
          pct: 0.5,
          model: 'v2025.03.14',
          modified: '2026-11-22T12:55:00Z',
        })),
      ],
    });
    const { ctx } = fakeCtx(api);
    const fetchFn = fakeFetch({ [EPSS_URL]: today });
    await epssDiff(job({ kind: 'epss-diff', sourceId: 'epss' }), ctx, { ...deps, fetch: fetchFn });
    expect(fetchFn.calls).toEqual([EPSS_URL]);
    const rows = inbox(api);
    const keys = rows.filter((r) => r.table === 'epss' && r.op === 'upsert').map((r) => r.row.key);
    expect(keys).not.toContain('CVE-2024-0001');
    expect(keys).toHaveLength(9);
    // 201 stored CVEs are missing today (over 1%): a short file is more likely than real removals, so none go.
    expect(rows.filter((r) => r.op === 'delete')).toEqual([]);
  });

  it('deletes a CVE FIRST stopped scoring when few are missing', async () => {
    const todayKeys = fixture('epss', 'today.csv')
      .split('\n')
      .filter((l) => l.startsWith('CVE-'))
      .map((l) => l.split(',')[0] as string);
    const many = Array.from({ length: 200 }, (_, i) => `CVE-2024-${String(5000 + i)}`);
    const csv = `${fixture('epss', 'today.csv')}${many.map((k) => `${k},0.01,0.5`).join('\n')}\n`;
    const api = fakeApi({
      epss: [...todayKeys, ...many, 'CVE-2024-0999'].map((key) => ({
        key,
        epss: 0.5,
        pct: 0.9,
        model: 'v2025.03.14',
        modified: '2026-11-21T12:55:00Z',
      })),
    });
    const { ctx } = fakeCtx(api);
    await epssDiff(job({ kind: 'epss-diff', sourceId: 'epss' }), ctx, {
      ...deps,
      fetch: fakeFetch({ [EPSS_URL]: () => new Response(gz(csv)) }),
    });
    expect(inbox(api).filter((r) => r.op === 'delete')).toEqual([
      { table: 'epss', op: 'delete', row: { key: 'CVE-2024-0999' } },
    ]);
  });
});

describe('parseEpss header', () => {
  const file = (head: string) => `${head}\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n`;
  it('accepts the header FIRST publishes', () => {
    const p = parseEpss(file('#model_version:v2026.06.15,score_date:2026-12-16T12:02:10Z'));
    expect(p.rows).toHaveLength(1);
  });
  it('rejects a malformed model_version or score_date, which would be copied into every row', () => {
    expect(() => parseEpss(file(`#model_version:${'x'.repeat(40)},score_date:2026-12-16T12:02:10Z`))).toThrow(
      /model_version/,
    );
    expect(() => parseEpss(file('#model_version:v2026.06.15,score_date:2026-12-16 junk'))).toThrow(
      /score_date/,
    );
  });
  it('counts an over-long CVE number as a bad row', () => {
    const p = parseEpss(
      file('#model_version:v2026.06.15,score_date:2026-12-16T12:02:10Z').replace('0001', '12345678'),
    );
    expect(p.rows).toHaveLength(0);
  });
});
