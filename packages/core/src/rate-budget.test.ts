import { describe, expect, it } from 'vitest';
import { perWindowOf, RATE_WINDOW_MS, takeRateSlot, windowStart } from './rate-budget';

/** A D1 stand-in that runs the guard's two statements on a Map. */
function fakeDb() {
  const rows = new Map<string, number>();
  let meter = 0;
  const db = {
    prepare: (sql: string) => ({
      bind: (...args: unknown[]) => ({ sql, args }),
    }),
    batch: async (stmts: { sql: string; args: unknown[] }[]) =>
      stmts.map(({ sql, args }) => {
        if (sql.startsWith('INSERT INTO rate_budget')) {
          const [grp, start, cap] = args as [string, number, number];
          const k = `${grp}|${start}`;
          const n = rows.get(k);
          if (n === undefined) rows.set(k, 1);
          else if (n < cap) rows.set(k, n + 1);
          else return { results: [] };
          return { results: [{ requests: rows.get(k) }] };
        }
        if (sql.startsWith('INSERT INTO budget')) {
          meter++;
          return { results: [] };
        }
        throw new Error(`unexpected SQL: ${sql}`);
      }),
  };
  return { db: db as unknown as D1Database, rows, meter: () => meter };
}

describe('shared rate budget', () => {
  it('allows half a minute of perMinute per 30 s window, at least one', () => {
    expect(perWindowOf(8)).toBe(4);
    expect(perWindowOf(60)).toBe(30);
    expect(perWindowOf(1)).toBe(1);
  });

  it('takes slots until the window is full, then answers the time left in it', async () => {
    const f = fakeDb();
    const now = new Date('2026-12-18T10:15:20.000Z');
    expect(windowStart(now)).toBe(Date.parse('2026-12-18T10:15:00.000Z'));
    for (let i = 0; i < 4; i++) expect(await takeRateSlot(f.db, 'nvd', 4, now)).toBe(0);
    expect(await takeRateSlot(f.db, 'nvd', 4, now)).toBe(10_000);
    expect(await takeRateSlot(f.db, 'nvd', 4, new Date(now.getTime() + RATE_WINDOW_MS))).toBe(0);
    expect(f.meter()).toBe(6);
  });
});
