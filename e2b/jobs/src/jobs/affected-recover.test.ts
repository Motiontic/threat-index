import { gunzipSync, gzipSync } from 'node:zlib';
import { MAX_RECOVER_STEADY_RESERVE, RECOVER_STEADY_RESERVE, WATCHDOG_WRITE_LINE } from '@ti/core/budget';
import { inboxChunkKey, inboxManifestKey } from '@ti/core/inbox';
import { jobPrefix, pendingPackageKey } from '@ti/core/r2-keys';
import type { AdvisoryRecord } from '@ti/core/types';
import { affectedRows } from '@ti/linker/affected';
import { describe, expect, it } from 'vitest';
import { deterministicUlid } from '../lib/ulid.ts';
import { type FakeApi, fakeApi, fakeCtx, job } from '../test-support.ts';
import { backfill, MALICIOUS_STATE_KEY, run, STATE_KEY } from './affected-backfill.ts';
import { RECOVER_STATE_KEY, type RecoverCounts, recover, STUCK_RUNS } from './affected-recover.ts';

const SRC = 'github-advisory-db';
const blocked = (async () => {
  throw new TypeError('blocked');
}) as unknown as typeof fetch;
const NOW = Date.parse('2026-12-19T02:30:00Z');
const deps = () => ({ fetch: blocked, duckdb: () => null, now: () => new Date(NOW) });
const limits = (cap: number) => ({ dailyWriteCap: cap, runBudgetMs: 40 * 60 * 1000 });

/** Two load jobs that dropped their package rows, and one that did not. */
const DROP_A = '01MA375P632HZKGMJ1B5T4TFE1-0';
const DROP_B = '01MA3HF8VNSKKGPVR7QP87D75X-0';
const CLEAN = '01M8GP42DMV0RD6DVEM498C1MY-0';
const RUN = '01MA4000000000000000000000';

const advisory = (n: number, over: Partial<AdvisoryRecord> = {}): AdvisoryRecord => ({
  source: SRC,
  sourceId: `GHSA-aaaa-bbbb-000${n}`,
  vulnKey: `CVE-2026-100${n}`,
  status: 'active',
  modified: '2026-12-10T00:00:00.000Z',
  affected: [{ ecosystem: 'npm', name: `pkg-${n}`, rangeType: 'ECOSYSTEM', introduced: '0', fixed: '1.0.0' }],
  reviewed: true,
  ...over,
});

let part = 0;
const putPart = (api: FakeApi, jobId: string, records: AdvisoryRecord[]) =>
  api.putObject(
    `lake/records/${SRC}/2026/part-${jobId}${part++ === 0 ? '' : `-p${part}`}.ndjson.gz`, // as first-load.ts names them
    gzipSync(
      `${records.map((r, n) => JSON.stringify({ source: SRC, job_id: jobId, n, record: JSON.stringify(r) })).join('\n')}\n`,
    ),
    'application/octet-stream',
  );
/** What D1 holds for a record loaded at `modified`: its package_advisories row and its ranges. */
const storedOf = (a: AdvisoryRecord) => {
  const plan = affectedRows(a);
  return { advisory: { ...plan.advisory }, ranges: plan.ranges.map((r) => ({ ...r })) };
};

/**
 * 1: missing (no stored row). 2: stale, and its new version drops `pkg-2b` (one stored range to delete). 3: current.
 * 4: withdrawn since it was stored (every stored range to delete). 5: missing, but only in the clean job (not asked).
 */
function seeded(): FakeApi {
  const old2 = advisory(2, {
    modified: '2026-11-01T00:00:00.000Z',
    affected: [
      { ecosystem: 'npm', name: 'pkg-2', rangeType: 'ECOSYSTEM', introduced: '0', fixed: '0.9.0' },
      { ecosystem: 'npm', name: 'pkg-2b', rangeType: 'ECOSYSTEM', introduced: '0', fixed: '0.1.0' },
    ],
  });
  const old4 = advisory(4, { modified: '2026-11-01T00:00:00.000Z' });
  const s2 = storedOf(old2);
  const s3 = storedOf(advisory(3));
  const s4 = storedOf(old4);
  const api = fakeApi({
    package_advisories: [s2.advisory, s3.advisory, s4.advisory],
    affected: [...s2.ranges, ...s3.ranges, ...s4.ranges],
  });
  void putPart(api, DROP_A, [advisory(1), advisory(2)]);
  void putPart(api, DROP_B, [advisory(3), advisory(4, { status: 'withdrawn' })]);
  void putPart(api, CLEAN, [advisory(5)]);
  void api.putObject(pendingPackageKey(SRC, DROP_A), '{}', 'application/json');
  return api;
}

const text = (api: FakeApi, key: string) => new TextDecoder().decode(api.store.get(key));
const counts = (api: FakeApi, id: string) =>
  JSON.parse(text(api, `${jobPrefix(id)}counts.json`)) as RecoverCounts;
const sentRows = (api: FakeApi, id: string) => {
  const m = JSON.parse(text(api, inboxManifestKey(id))) as { chunks: { key: string }[] };
  return m.chunks.flatMap((_, n) =>
    gunzipSync(api.store.get(inboxChunkKey(id, n)) as Uint8Array)
      .toString()
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { table: string; op: string; row: Record<string, unknown> }),
  );
};
const brief = (r: { table: string; op: string; row: Record<string, unknown> }) =>
  `${r.table}:${r.op}:${r.row.source_id}${r.table === 'affected' ? `:${r.row.name}` : ''}`;

describe('affected-backfill only: recover', () => {
  it('dry run: counts missing and stale records of the pending jobs, lists their ids, changes nothing', async () => {
    const api = seeded();
    const { ctx } = fakeCtx(api);
    const before = [...api.store.keys()].sort();
    await recover(job({ id: RUN, kind: 'affected-backfill' }), ctx, deps(), limits(1_000_000), {
      jobs: { [SRC]: [DROP_B] },
      dryRun: true,
    });
    const c = counts(api, RUN).sources[SRC];
    expect(c).toMatchObject({
      jobs: [DROP_A, DROP_B],
      records: 4,
      missing: 1,
      stale: 2,
      current: 1,
      sent: 0,
    });
    expect(c?.byJob).toEqual({ [DROP_A]: { missing: 1, stale: 1 }, [DROP_B]: { missing: 0, stale: 1 } });
    expect(text(api, `${jobPrefix(RUN)}recover-ids.tsv`)).toBe(
      `GHSA-aaaa-bbbb-0001\t${DROP_A}\tmissing\nGHSA-aaaa-bbbb-0002\t${DROP_A}\tstale\nGHSA-aaaa-bbbb-0004\t${DROP_B}\tstale\n`,
    );
    expect(sentRows(api, RUN)).toEqual([]);
    // Only the job's own files and its empty manifest: no marker, no state.
    const added = [...api.store.keys()].filter((k) => !before.includes(k));
    expect(added.every((k) => k.startsWith(jobPrefix(RUN)) || k.startsWith(`inbox/${RUN}/`))).toBe(true);
  });

  it('sends missing and stale records whole: every range, deletes for ranges gone (all, when withdrawn), the advisory', async () => {
    const api = seeded();
    const { ctx } = fakeCtx(api);
    await recover(job({ id: RUN, kind: 'affected-backfill' }), ctx, deps(), limits(1_000_000), {
      jobs: { [SRC]: [DROP_B] },
    });
    expect(sentRows(api, RUN).map(brief)).toEqual([
      'affected:upsert:GHSA-aaaa-bbbb-0001:pkg-1',
      'package_advisories:upsert:GHSA-aaaa-bbbb-0001',
      'affected:upsert:GHSA-aaaa-bbbb-0002:pkg-2',
      'affected:delete:GHSA-aaaa-bbbb-0002:pkg-2b',
      'package_advisories:upsert:GHSA-aaaa-bbbb-0002',
      'affected:delete:GHSA-aaaa-bbbb-0004:pkg-4',
      'package_advisories:upsert:GHSA-aaaa-bbbb-0004',
    ]);
    // The clean job's record 5 is not this pass's: it was never asked for.
    expect(sentRows(api, RUN).some((r) => r.row.source_id === 'GHSA-aaaa-bbbb-0005')).toBe(false);
    // The request's job became a marker, so a run that stops short is carried on by the cron; both stay until a
    // run finds nothing left.
    expect(api.store.has(pendingPackageKey(SRC, DROP_A))).toBe(true);
    expect(api.store.has(pendingPackageKey(SRC, DROP_B))).toBe(true);
    expect(JSON.parse(text(api, RECOVER_STATE_KEY))).toMatchObject({ day: '2026-12-19', writesToday: 22 });
  });

  it("downloads only the pending jobs' lake parts", async () => {
    // protects=a nightly recovery does not download a source's whole lake (re-review nit); fails_when=another job's
    // part is fetched; no_claim=parquet decoding
    const api = seeded();
    const fetched: string[] = [];
    const getObject = api.getObject.bind(api);
    api.getObject = async (key) => {
      if (key.startsWith('lake/records/')) fetched.push(key);
      return getObject(key);
    };
    await recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps(), limits(1_000_000), {
      dryRun: true,
    });
    expect(fetched).toHaveLength(1);
    expect(fetched[0]).toContain(`part-${DROP_A}`); // the one marker; not DROP_B (not asked) or CLEAN
    expect(counts(api, RUN).sources[SRC]).toMatchObject({ missing: 1, stale: 1 });
  });

  it('is idempotent: once D1 holds the rows, a rerun sends nothing and removes the markers', async () => {
    const api = seeded();
    await recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps(), limits(1_000_000));
    // The loader applied the chunks.
    const loaded = [advisory(1), advisory(2), advisory(3), advisory(4, { status: 'withdrawn' })].map(
      storedOf,
    );
    api.tables.package_advisories = loaded.map((s) => s.advisory);
    api.tables.affected = loaded.flatMap((s) => s.ranges);
    const again = '01MA5000000000000000000000';
    await recover(job({ id: again, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps(), limits(1_000_000));
    expect(sentRows(api, again)).toEqual([]);
    expect(counts(api, again).sources[SRC]).toMatchObject({ missing: 0, stale: 0, current: 2, done: true });
    expect([...api.store.keys()].filter((k) => k.includes('/pending/'))).toEqual([]);
  });

  it('stops at the daily cap it shares with the main pass, keeps the markers, and goes on the next day', async () => {
    const api = seeded();
    // The main pass already used most of today's cap.
    await api.putObject(
      STATE_KEY,
      JSON.stringify({ v: 1, countedBy: 'x', day: '2026-12-19', writesToday: 990, sources: {} }),
      'application/json',
    );
    await recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps(), limits(1_000));
    // 10 units left: record 1 (6 units) goes, record 2 (8 with its delete) does not.
    expect(sentRows(api, RUN).map(brief)).toEqual([
      'affected:upsert:GHSA-aaaa-bbbb-0001:pkg-1',
      'package_advisories:upsert:GHSA-aaaa-bbbb-0001',
    ]);
    expect(api.store.has(pendingPackageKey(SRC, DROP_A))).toBe(true);
  });

  it('removes a marker of a source without affected rows, and refuses a requested one', async () => {
    const api = seeded();
    const other = pendingPackageKey('cisa-kev', DROP_A);
    await api.putObject(other, '{}', 'application/json');
    await recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps(), limits(1_000_000));
    expect(api.store.has(other)).toBe(false);
    expect(counts(api, RUN).ignored).toEqual([other]);
    await expect(
      recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps(), limits(1_000_000), {
        jobs: { 'cisa-kev': [DROP_A] },
      }),
    ).rejects.toThrow('not a package source');
  });

  it("the main and malicious passes count the recovery pass's writes against today's cap too", async () => {
    // protects=one 600k cap for all three passes (re-review of #102); fails_when=a pass started by hand after the
    // 02:30 recovery gets a full cap of its own; no_claim=the recovery pass's own reading (tested above)
    const recovered = (writesToday: number) =>
      JSON.stringify({ v: 1, countedBy: RUN, day: '2026-12-19', writesToday, sources: {} });
    const api = seeded();
    await api.putObject(RECOVER_STATE_KEY, recovered(990), 'application/json');
    await api.putObject(
      STATE_KEY,
      JSON.stringify({ v: 1, countedBy: 'x', day: '2026-12-19', writesToday: 0, sources: {} }),
      'application/json',
    );
    await backfill(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps(), limits(1_000), {});
    // 10 units left: record 1 (6 units) goes, record 2 (6 more) does not.
    expect(sentRows(api, RUN).map(brief)).toEqual([
      'affected:upsert:GHSA-aaaa-bbbb-0001:pkg-1',
      'package_advisories:upsert:GHSA-aaaa-bbbb-0001',
    ]);

    const mal = seeded();
    void putPart(mal, DROP_A, [advisory(6, { malicious: true })]);
    await mal.putObject(RECOVER_STATE_KEY, recovered(1_000), 'application/json');
    const malRun = '01MA7000000000000000000000';
    await backfill(job({ id: malRun, kind: 'affected-backfill' }), fakeCtx(mal).ctx, deps(), limits(1_000), {
      only: 'malicious',
    });
    expect(sentRows(mal, malRun)).toEqual([]);
    // With the recovery's day over, the same malicious record goes out.
    await mal.putObject(RECOVER_STATE_KEY, recovered(0), 'application/json');
    await mal.deleteObject(MALICIOUS_STATE_KEY);
    await backfill(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(mal).ctx, deps(), limits(1_000), {
      only: 'malicious',
    });
    expect(sentRows(mal, RUN).map(brief)).toContain('package_advisories:upsert:GHSA-aaaa-bbbb-0006');
  });

  it('the main pass sends no deletes for the same records: why recovery is its own pass', async () => {
    const api = seeded();
    await api.putObject(
      STATE_KEY,
      JSON.stringify({ v: 1, countedBy: 'x', day: '2026-12-19', writesToday: 0, sources: {} }),
      'application/json',
    );
    await backfill(
      job({ id: RUN, kind: 'affected-backfill' }),
      fakeCtx(api).ctx,
      deps(),
      limits(1_000_000),
      {},
    );
    const sent = sentRows(api, RUN);
    expect(sent.some((r) => r.op === 'delete')).toBe(false);
    // ...and it re-sends the current record 3 and the clean job's record 5 too.
    expect(sent.filter((r) => r.table === 'package_advisories').map((r) => r.row.source_id)).toContain(
      'GHSA-aaaa-bbbb-0003',
    );
  });

  it('run reads only: recover, jobs and dryRun from request.json', async () => {
    const api = seeded();
    await api.putObject(
      `${jobPrefix(RUN)}request.json`,
      JSON.stringify({ kind: 'affected-backfill', only: 'recover', jobs: { [SRC]: [DROP_B] }, dryRun: true }),
      'application/json',
    );
    await run(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps());
    expect(counts(api, RUN)).toMatchObject({ dryRun: true, sources: { [SRC]: { missing: 1, stale: 2 } } });
    const bad = '01MA6000000000000000000000';
    await api.putObject(
      `${jobPrefix(bad)}request.json`,
      JSON.stringify({ kind: 'affected-backfill', only: 'recover', jobs: { [SRC]: ['../x'] } }),
      'application/json',
    );
    await expect(run(job({ id: bad, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps())).rejects.toThrow(
      'jobs must map',
    );
  });
  it("run uses this environment's recovery cap from request.json, above the main pass's 600k", async () => {
    // protects=the owner's per-environment recovery cap (about 1,000,000 a day); fails_when=the stamped cap is ignored
    // or the 600k default is kept; no_claim=ti-api's stamping (apps/api internal-jobs.workers.test.ts)
    const req = (id: string, extra: object) =>
      api.putObject(
        `${jobPrefix(id)}request.json`,
        JSON.stringify({ kind: 'affected-backfill', only: 'recover', ...extra }),
        'application/json',
      );
    const api = seeded();
    // The main pass used 600k today: at the default cap nothing is left.
    await api.putObject(
      STATE_KEY,
      JSON.stringify({ v: 1, countedBy: 'x', day: '2026-12-19', writesToday: 600_000, sources: {} }),
      'application/json',
    );
    await req(RUN, {});
    await run(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps());
    expect(counts(api, RUN)).toMatchObject({
      dailyWriteCap: 600_000,
      meterAtStart: null,
      watchdogRoom: null,
    });
    expect(sentRows(api, RUN)).toEqual([]);
    const big = '01MA8000000000000000000000';
    await req(big, { dailyWriteCap: 1_000_000, meterAtStart: 50_000 });
    await run(job({ id: big, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps());
    expect(counts(api, big)).toMatchObject({ dailyWriteCap: 1_000_000, meterAtStart: 50_000 });
    expect(counts(api, big).sources[SRC]).toMatchObject({ sent: 2, units: 16 }); // records 1 and 2 (DROP_A, the one marker);
    const bad = '01MA9000000000000000000000';
    await req(bad, { dailyWriteCap: 5_000_000 });
    await expect(run(job({ id: bad, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps())).rejects.toThrow(
      'dailyWriteCap is out of range',
    );
    await req(bad, { meterAtStart: -1 });
    await expect(run(job({ id: bad, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps())).rejects.toThrow(
      'meterAtStart',
    );
  });

  it('stops short of the watchdog line, whatever the cap', async () => {
    // protects=recovery cannot carry the day past the watchdog's 80% line (owner, 1 M a day); fails_when=it sends up
    // to its cap with the meter already near the line; no_claim=steady writes later in the day (never stopped)
    const api = seeded();
    const { ctx, logs } = fakeCtx(api);
    await recover(job({ id: RUN, kind: 'affected-backfill' }), ctx, deps(), limits(1_000_000), {
      meterAtStart: WATCHDOG_WRITE_LINE - RECOVER_STEADY_RESERVE - 10,
    });
    expect(counts(api, RUN)).toMatchObject({ watchdogRoom: 10 });
    // 10 units of room: record 1 (6 units) goes, record 2 does not.
    expect(sentRows(api, RUN).map(brief)).toEqual([
      'affected:upsert:GHSA-aaaa-bbbb-0001:pkg-1',
      'package_advisories:upsert:GHSA-aaaa-bbbb-0001',
    ]);
    expect(logs.some((l) => l.msg === 'watchdog line')).toBe(true);
    // Meter already past the line: nothing at all, and the markers stay.
    const over = seeded();
    await recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(over).ctx, deps(), limits(1_000_000), {
      meterAtStart: WATCHDOG_WRITE_LINE,
    });
    expect(sentRows(over, RUN)).toEqual([]);
    expect(over.store.has(pendingPackageKey(SRC, DROP_A))).toBe(true);
  });

  it('day 1 (meter 226,971) with the 200,000 floor sends up to 853,029; the reserve is clamped to 200k..500k', async () => {
    // protects=the owner's ~1 M a day and a reserve no odd day can blow up; fails_when=the floor or the 500,000 clamp is
    // ignored (a stamped 3,370,689 would send nothing), or the stamped reserve is ignored; no_claim=how ti-api measures
    // the reserve (@ti/core budget.test.ts)
    const api = seeded();
    await recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps(), limits(1_000_000), {
      meterAtStart: 226_971,
      steadyReserve: RECOVER_STEADY_RESERVE,
    });
    expect(counts(api, RUN)).toMatchObject({
      meterAtStart: 226_971,
      steadyReserve: 200_000,
      watchdogRoom: 853_029,
    });
    // Everything pending goes (16 units, far under the room).
    expect(counts(api, RUN).sources[SRC]).toMatchObject({ sent: 2, units: 16 });

    // An outlier reserve is clamped to 500,000: room 553,029, and the pass still sends.
    const odd = seeded();
    const { ctx, logs } = fakeCtx(odd);
    await recover(job({ id: RUN, kind: 'affected-backfill' }), ctx, deps(), limits(1_000_000), {
      meterAtStart: 226_971,
      steadyReserve: 3_370_689,
    });
    expect(counts(odd, RUN)).toMatchObject({
      steadyReserve: MAX_RECOVER_STEADY_RESERVE,
      watchdogRoom: 553_029,
    });
    expect(counts(odd, RUN).sources[SRC]).toMatchObject({ sent: 2 });
    expect(logs.some((l) => l.msg === 'watchdog line')).toBe(true);

    // A measured reserve between the bounds is used as is: one that leaves 10 units sends record 1 (6), not record 2.
    const some = seeded();
    await recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(some).ctx, deps(), limits(1_000_000), {
      meterAtStart: WATCHDOG_WRITE_LINE - 300_000 - 10,
      steadyReserve: 300_000,
    });
    expect(counts(some, RUN)).toMatchObject({ steadyReserve: 300_000, watchdogRoom: 10 });
    expect(sentRows(some, RUN).map(brief)).toEqual([
      'affected:upsert:GHSA-aaaa-bbbb-0001:pkg-1',
      'package_advisories:upsert:GHSA-aaaa-bbbb-0001',
    ]);

    // Never less than the floor, whatever a request says; past the line nothing goes and the markers stay.
    const low = seeded();
    await recover(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(low).ctx, deps(), limits(1_000_000), {
      meterAtStart: WATCHDOG_WRITE_LINE - RECOVER_STEADY_RESERVE,
      steadyReserve: 0,
    });
    expect(counts(low, RUN)).toMatchObject({ steadyReserve: RECOVER_STEADY_RESERVE, watchdogRoom: 0 });
    expect(sentRows(low, RUN)).toEqual([]);
    expect(low.store.has(pendingPackageKey(SRC, DROP_A))).toBe(true);
  });

  it('run reads steadyReserve from request.json and rejects a bad one', async () => {
    // protects=ti-api's measured reserve reaches the pass; fails_when=it is dropped between request.json and recover;
    // no_claim=ti-api's stamping (apps/api internal-jobs.workers.test.ts)
    const api = seeded();
    const req = (id: string, extra: object) =>
      api.putObject(
        `${jobPrefix(id)}request.json`,
        JSON.stringify({ kind: 'affected-backfill', only: 'recover', ...extra }),
        'application/json',
      );
    await req(RUN, {
      dailyWriteCap: 1_000_000,
      meterAtStart: WATCHDOG_WRITE_LINE - 400_000,
      steadyReserve: 400_000,
    });
    await run(job({ id: RUN, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps());
    expect(counts(api, RUN)).toMatchObject({ steadyReserve: 400_000, watchdogRoom: 0 });
    expect(sentRows(api, RUN)).toEqual([]);
    const bad = '01MA9000000000000000000000';
    await req(bad, { meterAtStart: 0, steadyReserve: 1.5 });
    await expect(run(job({ id: bad, kind: 'affected-backfill' }), fakeCtx(api).ctx, deps())).rejects.toThrow(
      'steadyReserve',
    );
  });

  it('logs `recovery not converging` once a source has had work for STUCK_RUNS write runs in a row', async () => {
    // protects=a record that never becomes current is noticed (re-review nit); fails_when=no log, or the count
    // survives a run that finishes the source; no_claim=why the record does not load
    const api = seeded();
    const entry = {
      after: null,
      done: false,
      completedAt: null,
      records: STUCK_RUNS - 2,
      rows: 0,
      writes: 0,
    };
    await api.putObject(
      RECOVER_STATE_KEY,
      JSON.stringify({ v: 1, countedBy: RUN, day: '2026-12-18', writesToday: 0, sources: { [SRC]: entry } }),
      'application/json',
    );
    const first = fakeCtx(api);
    await recover(job({ id: RUN, kind: 'affected-backfill' }), first.ctx, deps(), limits(10));
    expect(first.logs.some((l) => l.msg === 'recovery not converging')).toBe(false);
    const second = fakeCtx(api);
    await recover(
      job({ id: '01MAA000000000000000000000', kind: 'affected-backfill' }),
      second.ctx,
      deps(),
      limits(10),
    );
    expect(second.logs.find((l) => l.msg === 'recovery not converging')?.extra).toMatchObject({
      source: SRC,
      runs: STUCK_RUNS,
    });
  });
});
