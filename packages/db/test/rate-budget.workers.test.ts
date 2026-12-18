import { env } from 'cloudflare:workers';
import { pruneRateBudget, RATE_WINDOW_MS, takeRateSlot } from '@ti/core/rate-budget';
import { beforeEach, describe, expect, it } from 'vitest';

const db = env.DB_CONTROL;
const NOW = new Date('2026-12-18T10:15:05.000Z'); // 5 s into its 30 s window

beforeEach(async () => {
  await db.batch([db.prepare('DELETE FROM rate_budget'), db.prepare('DELETE FROM budget')]);
});

describe('shared rate budget on real D1 (control 0007)', () => {
  // protects=NVD's limit, counted across its CVE and CPE APIs (#97 review), when two Workers race for a window;
  // fails_when=more than perWindow slots are granted in one window, a refusal does not say how long to wait, or
  // another group is held by this one's count.
  it('grants at most perWindow slots per window under parallel takes, then answers the wait', async () => {
    const waits = await Promise.all(Array.from({ length: 12 }, () => takeRateSlot(db, 'nvd', 4, NOW)));
    expect(waits.filter((w) => w === 0)).toHaveLength(4);
    expect(waits.filter((w) => w > 0).every((w) => w === RATE_WINDOW_MS - 5000)).toBe(true);
    const row = await db.prepare('SELECT requests FROM rate_budget WHERE grp = ?1').bind('nvd').first<{
      requests: number;
    }>();
    expect(row?.requests).toBe(4);
    expect(await takeRateSlot(db, 'other', 4, NOW)).toBe(0);
    expect(await takeRateSlot(db, 'nvd', 4, new Date(NOW.getTime() + RATE_WINDOW_MS))).toBe(0);
    // Every take is counted on the D1 write meter.
    const meter = await db.prepare('SELECT d1_writes FROM budget').first<{ d1_writes: number }>();
    expect(meter?.d1_writes).toBe(14);
  });

  it('prunes windows older than a day', async () => {
    await takeRateSlot(db, 'nvd', 4, new Date(NOW.getTime() - 2 * 86_400_000));
    await takeRateSlot(db, 'nvd', 4, NOW);
    expect(await pruneRateBudget(db, NOW)).toBe(1);
    const left = await db.prepare('SELECT COUNT(*) AS n FROM rate_budget').first<{ n: number }>();
    expect(left?.n).toBe(1);
  });
});
