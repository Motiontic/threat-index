import { describe, expect, it } from 'vitest';
import {
  type BudgetDay,
  FIRST_LOAD_DAILY_CAP,
  MAX_FIRST_LOAD_DAILY_CAP,
  MAX_RECOVER_DAILY_CAP,
  MIN_FIRST_LOAD_DAILY_CAP,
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
  // Staging's budget rows as read on 19 Dec 2026 (ti_control, --remote SELECT). None is split: all predate control 0008.
  const staging: BudgetDay[] = [
    { day: '2026-12-11', d1Writes: 40_765, bulkWrites: null },
    { day: '2026-12-12', d1Writes: 35_185, bulkWrites: null },
    { day: '2026-12-13', d1Writes: 5_329, bulkWrites: null },
    { day: '2026-12-14', d1Writes: 15_119, bulkWrites: null },
    { day: '2026-12-15', d1Writes: 24_170, bulkWrites: null },
    { day: '2026-12-16', d1Writes: 52_830, bulkWrites: null },
    { day: '2026-12-17', d1Writes: 1_428_341, bulkWrites: null },
    { day: '2026-12-18', d1Writes: 3_370_689, bulkWrites: null },
    { day: '2026-12-19', d1Writes: 226_971, bulkWrites: null },
  ];

  it('day 1 on staging (19 Dec): the measured days leave the recovery pass nothing', () => {
    // protects=recovery never takes the room the feeds need (owner: up to 1 M a day, never at the expense of live
    // feeds); fails_when=the reserve is the flat 200,000 that let day 1 send 852,862 units and Ubuntu's 03:01 update job
    // carry the day past the line; no_claim=how the pass applies it (e2b affected-recover.test.ts)
    const r = normalWriteReserve(staging, '2026-12-19');
    expect(r.days.map((d) => d.day)).toEqual([
      '2026-12-12',
      '2026-12-13',
      '2026-12-14',
      '2026-12-15',
      '2026-12-16',
      '2026-12-17',
      '2026-12-18',
    ]);
    expect(r.days.length).toBe(NORMAL_WRITE_DAYS);
    // Over 7 days the 95th percentile (nearest rank) is the largest day; today's partial day is never read.
    expect(r.percentile).toBe(3_370_689);
    expect(r.reserve).toBe(3_370_689);
    expect(recoverWatchdogRoom(226_971, r.reserve)).toBeLessThan(0);
    // The flat reserve it replaces gave 853,029.
    expect(recoverWatchdogRoom(226_971)).toBe(853_029);
  });

  it('subtracts the backfill share of a split day, and counts a day not split yet whole', () => {
    const rows: BudgetDay[] = [
      { day: '2026-12-20', d1Writes: 1_100_000, bulkWrites: 1_000_000 }, // normal 100,000
      { day: '2026-12-21', d1Writes: 250_000, bulkWrites: null }, // not split: all 250,000 normal
      { day: '2026-12-22', d1Writes: 1_200_000, bulkWrites: 950_000 }, // normal 250,000
    ];
    const r = normalWriteReserve(rows, '2026-12-23');
    expect(r.days.filter((d) => d.normal > 0)).toEqual([
      { day: '2026-12-20', normal: 100_000, split: true },
      { day: '2026-12-21', normal: 250_000, split: false },
      { day: '2026-12-22', normal: 250_000, split: true },
    ]);
    // A day with no row wrote nothing: normal 0.
    expect(r.days.find((d) => d.day === '2026-12-16')).toEqual({ day: '2026-12-16', normal: 0, split: true });
    expect(r.reserve).toBe(250_000);
    // A quiet week with recovery running: the 1,000,000 cap still fits under the line.
    expect(recoverWatchdogRoom(30_000, r.reserve)).toBe(1_000_000);
  });

  it('never goes under RECOVER_STEADY_RESERVE (a new environment, or a quiet week)', () => {
    expect(normalWriteReserve([], '2026-12-19').reserve).toBe(RECOVER_STEADY_RESERVE);
    const quiet = normalWriteReserve(
      staging.filter((r) => r.day <= '2026-12-16'),
      '2026-12-17',
    );
    expect(quiet.percentile).toBe(52_830);
    expect(quiet.reserve).toBe(RECOVER_STEADY_RESERVE);
    expect(() => normalWriteReserve([], 'nope')).toThrow(RangeError);
  });

  it('only steady writes can be counted as bulk', async () => {
    await expect(
      reserveWrites(noQueries, 1, 'first-load', new Date(), FIRST_LOAD_DAILY_CAP, true),
    ).rejects.toThrow('only steady');
  });
});
