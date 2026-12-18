/**
 * Daily write budget meter, sized for Workers Paid. These are caps the project keeps for itself, not limits
 * Cloudflare enforces: D1 on Workers Paid includes 50 million rows written a month (indexes count), so about
 * 1,600,000 a day spread over a month, with the first load stopping at 1,000,000 to leave room for steady
 * updates. Steady updates are always counted but never blocked.
 */
export const D1_DAILY_WRITE_LIMIT = 1_600_000;
export const FIRST_LOAD_DAILY_CAP = 1_000_000;
/**
 * Bounds for a per-environment first-load cap (ti-loader's `FIRST_LOAD_DAILY_CAP` var). Below the minimum one
 * chunk (≤ 500 rows, each counted with its indexes) might never fit; above the maximum is the whole month's
 * included 50 million rows in a day, so it is a typo.
 */
export const MIN_FIRST_LOAD_DAILY_CAP = 10_000;
export const MAX_FIRST_LOAD_DAILY_CAP = 50_000_000;
export const EMAIL_DAILY_CAP = 95; // Resend free plan: 100 a day
/** The watchdog flags a day whose meter passes 80% of D1_DAILY_WRITE_LIMIT (apps/collector/src/watchdog.ts). */
export const WATCHDOG_WRITE_LINE = 0.8 * D1_DAILY_WRITE_LIMIT;

/**
 * The `affected-backfill` recovery pass's daily cap (ti-api's `AFFECTED_RECOVER_DAILY_CAP` var, stamped into each
 * recover request). Unset means 600,000, the cap the main and malicious passes keep. The maximum is the watchdog
 * line: a value above it could only set the watchdog off. The pass still stops short of the line, whatever the cap
 * (e2b/jobs/src/jobs/affected-recover.ts).
 */
export const RECOVER_DAILY_CAP = 600_000;
export const MIN_RECOVER_DAILY_CAP = 10_000;
export const MAX_RECOVER_DAILY_CAP = WATCHDOG_WRITE_LINE;
/**
 * What the recovery pass leaves under the watchdog line for the rest of the day's steady writes (update cycles,
 * fills), after the meter it saw at start: it sends at most `WATCHDOG_WRITE_LINE - meter - this`.
 */
export const RECOVER_STEADY_RESERVE = 200_000;

/**
 * The recovery cap from an environment value, the same rules as parseFirstLoadCap: unset or empty means the
 * default; anything but a plain whole number from MIN_RECOVER_DAILY_CAP to MAX_RECOVER_DAILY_CAP fails closed to
 * the default, flagged `invalid`.
 */
export function parseRecoverCap(raw: unknown): { cap: number; invalid: boolean } {
  if (raw === undefined || raw === null || raw === '') return { cap: RECOVER_DAILY_CAP, invalid: false };
  if (typeof raw !== 'string' || !/^[1-9][0-9]{0,8}$/.test(raw))
    return { cap: RECOVER_DAILY_CAP, invalid: true };
  const n = Number(raw);
  if (n < MIN_RECOVER_DAILY_CAP || n > MAX_RECOVER_DAILY_CAP)
    return { cap: RECOVER_DAILY_CAP, invalid: true };
  return { cap: n, invalid: false };
}

export type WritePriority = 'steady' | 'first-load';

export function utcDay(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10);
}

export function secondsUntilUtcMidnight(now: Date = new Date()): number {
  const next = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - now.getTime()) / 1000));
}

export interface FirstLoadCap {
  cap: number;
  /** True when a value was set but rejected; `cap` is then the default. */
  invalid: boolean;
}

/**
 * The first-load cap from an environment value. Unset or empty means the default. Anything but a plain
 * whole number from MIN_FIRST_LOAD_DAILY_CAP to MAX_FIRST_LOAD_DAILY_CAP (no sign, spaces, separators or
 * exponent) fails closed to the default, flagged `invalid` so the caller can log it.
 */
export function parseFirstLoadCap(raw: unknown): FirstLoadCap {
  if (raw === undefined || raw === null || raw === '') return { cap: FIRST_LOAD_DAILY_CAP, invalid: false };
  if (typeof raw !== 'string' || !/^[1-9][0-9]{0,8}$/.test(raw))
    return { cap: FIRST_LOAD_DAILY_CAP, invalid: true };
  const n = Number(raw);
  if (n < MIN_FIRST_LOAD_DAILY_CAP || n > MAX_FIRST_LOAD_DAILY_CAP)
    return { cap: FIRST_LOAD_DAILY_CAP, invalid: true };
  return { cap: n, invalid: false };
}

function checkCap(cap: number): void {
  if (!Number.isSafeInteger(cap) || cap < 1)
    throw new RangeError(`first-load cap must be a positive integer: ${cap}`);
}

function checkCount(n: number, priority?: WritePriority, cap: number = FIRST_LOAD_DAILY_CAP): void {
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(`write count must be a non-negative integer: ${n}`);
  if (priority === 'first-load' && n > cap) {
    // It could never fit under the cap, so it would be deferred forever.
    throw new RangeError(`first-load write of ${n} exceeds the daily cap of ${cap}`);
  }
}

/**
 * Atomically reserves `n` writes for today. Returns false when a first-load batch must wait. `firstLoadCap`
 * only moves the line first-load stops at; the meter itself counts every write the same way.
 */
export async function reserveWrites(
  db: D1Database,
  n: number,
  priority: WritePriority,
  now: Date = new Date(),
  firstLoadCap: number = FIRST_LOAD_DAILY_CAP,
): Promise<boolean> {
  checkCap(firstLoadCap);
  checkCount(n, priority, firstLoadCap);
  if (n === 0) return true;
  const day = utcDay(now);
  if (priority === 'steady') {
    await db
      .prepare(
        'INSERT INTO budget (day, d1_writes) VALUES (?1, ?2) ON CONFLICT (day) DO UPDATE SET d1_writes = d1_writes + excluded.d1_writes',
      )
      .bind(day, n)
      .run();
    return true;
  }
  await db.prepare('INSERT INTO budget (day) VALUES (?1) ON CONFLICT(day) DO NOTHING').bind(day).run();
  const res = await db
    .prepare('UPDATE budget SET d1_writes = d1_writes + ?1 WHERE day = ?2 AND d1_writes + ?1 <= ?3')
    .bind(n, day, firstLoadCap)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

/** Gives back `n` reserved writes for today's meter, never going below 0. */
export async function releaseWrites(db: D1Database, n: number, now: Date = new Date()): Promise<void> {
  checkCount(n);
  if (n === 0) return;
  await db
    .prepare('UPDATE budget SET d1_writes = MAX(0, d1_writes - ?1) WHERE day = ?2')
    .bind(n, utcDay(now))
    .run();
}

export interface BudgetUsage {
  day: string;
  d1Writes: number;
  firstLoadCap: number;
  dailyLimit: number;
  firstLoadRemaining: number;
}

/** Today's usage, for the watchdog and /ops. Read only; zeros when today has no row yet. */
export async function budgetUsage(
  db: D1Database,
  now: Date = new Date(),
  firstLoadCap: number = FIRST_LOAD_DAILY_CAP,
): Promise<BudgetUsage> {
  checkCap(firstLoadCap);
  const day = utcDay(now);
  const row = await db
    .prepare('SELECT d1_writes FROM budget WHERE day = ?1')
    .bind(day)
    .first<{ d1_writes: number }>();
  const d1Writes = row?.d1_writes ?? 0;
  return {
    day,
    d1Writes,
    firstLoadCap,
    dailyLimit: D1_DAILY_WRITE_LIMIT,
    firstLoadRemaining: Math.max(0, firstLoadCap - d1Writes),
  };
}
