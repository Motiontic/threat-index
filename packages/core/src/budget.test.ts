import { describe, expect, it } from 'vitest';
import {
  FIRST_LOAD_DAILY_CAP,
  MAX_FIRST_LOAD_DAILY_CAP,
  MAX_RECOVER_DAILY_CAP,
  MIN_FIRST_LOAD_DAILY_CAP,
  MIN_RECOVER_DAILY_CAP,
  parseFirstLoadCap,
  parseRecoverCap,
  RECOVER_DAILY_CAP,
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
