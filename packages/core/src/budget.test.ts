import { describe, expect, it } from 'vitest';
import {
  type BudgetDay,
  FIRST_LOAD_DAILY_CAP,
  MAX_FIRST_LOAD_DAILY_CAP,
  MAX_RECOVER_DAILY_CAP,
  MAX_RECOVER_STEADY_RESERVE,
  MIN_FIRST_LOAD_DAILY_CAP,
  MIN_NORMAL_WRITE_DAYS,
  MIN_RECOVER_DAILY_CAP,
  NORMAL_WRITE_DAYS,
  normalWriteReserve,
  parseFirstLoadCap,
  parseRecoverCap,
  RECOVER_DAILY_CAP,
  RECOVER_STEADY_RESERVE,
  recoverWatchdogRoom,
  releaseWrites,
  reserveWrites,
  secondsUntilUtcMidnight,
  utcDay,
} from './budget';

/** A D1 stub that fails the test if any query is prepared. */
const noQueries = {
  prepare() {
    throw new Error('unexpected query');
  },
} as unknown as D1Database;

describe('budget argument checks (no D1 needed)', () => {
  it('n = 0 returns true with no query', async () => {
    expect(await reserveWrites(noQueries, 0, 'steady')).toBe(true);
    expect(await reserveWrites(noQueries, 0, 'first-load')).toBe(true);
    await releaseWrites(noQueries, 0);
  });
  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53])('rejects n = %s', async (n) => {
    await expect(reserveWrites(noQueries, n, 'steady')).rejects.toBeInstanceOf(RangeError);
    await expect(releaseWrites(noQueries, n)).rejects.toBeInstanceOf(RangeError);
  });
  it('rejects a first-load n above the cap, but not a steady one', async () => {
    await expect(reserveWrites(noQueries, FIRST_LOAD_DAILY_CAP + 1, 'first-load')).rejects.toBeInstanceOf(
      RangeError,
    );
  });
});

describe('parseFirstLoadCap', () => {
  it('unset or empty is the default, not invalid', () => {
    for (const raw of [undefined, null, ''])
      expect(parseFirstLoadCap(raw)).toEqual({ cap: FIRST_LOAD_DAILY_CAP, invalid: false });
  });
  it('a plain whole number in range is used', () => {
    expect(parseFirstLoadCap('3000000')).toEqual({ cap: 3_000_000, invalid: false });
    expect(parseFirstLoadCap(String(MIN_FIRST_LOAD_DAILY_CAP)).cap).toBe(MIN_FIRST_LOAD_DAILY_CAP);
    expect(parseFirstLoadCap(String(MAX_FIRST_LOAD_DAILY_CAP)).cap).toBe(MAX_FIRST_LOAD_DAILY_CAP);
  });
  it.each([
    '0',
    '-1',
    '+500000',
    ' 500000',
    '500000 ',
    '500,000',
    '500_000',
    '5e6',
    '0x100000',
    '1000000.5',
    '0500000',
    'NaN',
    'Infinity',
    'abc',
    String(MIN_FIRST_LOAD_DAILY_CAP - 1),
    String(MAX_FIRST_LOAD_DAILY_CAP + 1),
    '9999999999999999999999',
  ])('a bad value %j fails closed to the default', (raw) => {
    expect(parseFirstLoadCap(raw)).toEqual({ cap: FIRST_LOAD_DAILY_CAP, invalid: true });
  });
  it.each([5_000_000, true, {}])('a non-string %j fails closed to the default', (raw) => {
    expect(parseFirstLoadCap(raw)).toEqual({ cap: FIRST_LOAD_DAILY_CAP, invalid: true });
  });
});

describe('parseRecoverCap', () => {
  // protects=the recovery pass's per-environment cap (owner: about 1,000,000 a day); fails_when=a typo or a value
  // over the watchdog line is used; no_claim=the pass's own stop short of the line (affected-recover.test.ts)
  it('unset or empty is 600,000, not invalid', () => {
    for (const raw of [undefined, null, ''])
      expect(parseRecoverCap(raw)).toEqual({ cap: RECOVER_DAILY_CAP, invalid: false });
    expect(RECOVER_DAILY_CAP).toBe(600_000);
  });
  it('a plain whole number up to the watchdog line is used', () => {
    expect(parseRecoverCap('1000000')).toEqual({ cap: 1_000_000, invalid: false });
    expect(parseRecoverCap(String(MIN_RECOVER_DAILY_CAP)).cap).toBe(MIN_RECOVER_DAILY_CAP);
    expect(MAX_RECOVER_DAILY_CAP).toBe(1_280_000);
    expect(parseRecoverCap(String(MAX_RECOVER_DAILY_CAP)).cap).toBe(MAX_RECOVER_DAILY_CAP);
  });
  it.each([
    '0',
    '+1000000',
    '1,000,000',
    '1e6',
    ' 1000000',
    String(MIN_RECOVER_DAILY_CAP - 1),
    String(MAX_RECOVER_DAILY_CAP + 1),
    '3000000',
    1_000_000,
  ])('a bad value %j fails closed to 600,000', (raw) => {
    expect(parseRecoverCap(raw)).toEqual({ cap: RECOVER_DAILY_CAP, invalid: true });
  });
});

describe('a configured first-load cap (no D1 needed)', () => {
  it('rejects a first-load n above the configured cap', async () => {
    await expect(reserveWrites(noQueries, 20_001, 'first-load', new Date(), 20_000)).rejects.toBeInstanceOf(
      RangeError,
    );
  });
  it.each([0, -1, 1.5, Number.NaN])('rejects a cap of %s', async (cap) => {
    await expect(reserveWrites(noQueries, 1, 'first-load', new Date(), cap)).rejects.toBeInstanceOf(
      RangeError,
    );
  });
});

describe('utc helpers', () => {
  it('utcDay and secondsUntilUtcMidnight', () => {
    expect(utcDay(new Date('2026-11-23T23:59:59Z'))).toBe('2026-11-23');
    expect(secondsUntilUtcMidnight(new Date('2026-11-23T23:59:30Z'))).toBe(30);
    expect(secondsUntilUtcMidnight(new Date('2026-11-24T00:00:00Z'))).toBe(86_400);
  });
});

describe('the recovery reserve for normal writes (normalWriteReserve)', () => {
  // Staging's budget rows as read on 19 Dec 2026 (ti_control, --remote SELECT). None is split: control 0008 sets every
  // row that exists when it is applied to bulk_writes NULL.
  const staging: BudgetDay[] = [
    { day: '2026-12-12', d1Writes: 35_185, bulkWrites: null },
    { day: '2026-12-13', d1Writes: 5_329, bulkWrites: null },
    { day: '2026-12-14', d1Writes: 15_119, bulkWrites: null },
    { day: '2026-12-15', d1Writes: 24_170, bulkWrites: null },
    { day: '2026-12-16', d1Writes: 52_830, bulkWrites: null },
    { day: '2026-12-17', d1Writes: 1_428_341, bulkWrites: null },
    { day: '2026-12-18', d1Writes: 3_370_689, bulkWrites: null },
    { day: '2026-12-19', d1Writes: 1_283_457, bulkWrites: null },
  ];
  const split = (day: string, normal: number, bulk = 0): BudgetDay => ({
    day,
    d1Writes: normal + bulk,
    bulkWrites: bulk,
  });

  it('no split days: the 200,000 floor, so day 1 (meter 226,971) still sends about 853k', () => {
    // protects=the owner's ~1 M a day; fails_when=days from before the split (which hold the backfill itself) size the
    // reserve, as the first version did (3,370,689: recovery paused for a week); no_claim=how the pass applies it
    const r = normalWriteReserve(staging, '2026-12-20');
    expect(r).toEqual({ reserve: RECOVER_STEADY_RESERVE, percentile: null, days: [] });
    expect(recoverWatchdogRoom(226_971, r.reserve)).toBe(853_029);
    expect(normalWriteReserve([], '2026-12-20').reserve).toBe(RECOVER_STEADY_RESERVE);
  });

  it('fewer than 3 split days: still the floor; 3 split days: their p95', () => {
    const two = [split('2026-12-20', 300_000, 800_000), split('2026-12-21', 350_000, 850_000)];
    expect(normalWriteReserve([...staging, ...two], '2026-12-22')).toMatchObject({
      reserve: RECOVER_STEADY_RESERVE,
      percentile: null,
    });
    const three = [...two, split('2026-12-22', 280_000, 900_000)];
    const r = normalWriteReserve([...staging, ...three], '2026-12-23');
    // Only the split days, without their backfill share; today's partial row is never read.
    expect(r.days).toEqual([
      { day: '2026-12-20', normal: 300_000 },
      { day: '2026-12-21', normal: 350_000 },
      { day: '2026-12-22', normal: 280_000 },
    ]);
    expect(r.percentile).toBe(350_000);
    expect(r.reserve).toBe(350_000);
    expect(recoverWatchdogRoom(226_971, r.reserve)).toBe(703_029);
    expect(MIN_NORMAL_WRITE_DAYS).toBe(3);
  });

  it('a huge outlier day is clamped to 500,000, so one odd day cannot stop recovery', () => {
    const days = [
      split('2026-12-20', 60_000),
      split('2026-12-21', 3_370_689), // an odd day: a republish, a fill
      split('2026-12-22', 50_000),
      split('2026-12-23', 40_000),
    ];
    const r = normalWriteReserve(days, '2026-12-24');
    expect(r.percentile).toBe(3_370_689);
    expect(r.reserve).toBe(MAX_RECOVER_STEADY_RESERVE);
    expect(recoverWatchdogRoom(226_971, r.reserve)).toBe(553_029);
  });

  it('a quiet week keeps the floor; at most the 7 latest split days count', () => {
    const quiet = [
      split('2026-12-10', 900_000), // the 8th split day back: not counted
      ...['11', '12', '13', '14', '15', '16', '17'].map((d, i) =>
        split(`2026-12-${d}`, 40_000 + i * 1_000, 500_000),
      ),
    ];
    const r = normalWriteReserve(quiet, '2026-12-18');
    expect(r.days).toHaveLength(NORMAL_WRITE_DAYS);
    expect(r.percentile).toBe(46_000);
    expect(r.reserve).toBe(RECOVER_STEADY_RESERVE);
    expect(() => normalWriteReserve([], 'nope')).toThrow(RangeError);
  });

  it('only steady writes can be counted as bulk', async () => {
    await expect(
      reserveWrites(noQueries, 1, 'first-load', new Date(), FIRST_LOAD_DAILY_CAP, true),
    ).rejects.toThrow('only steady');
  });
});
