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
 * The least the recovery pass leaves under the watchdog line for the rest of the day's normal writes, after the meter
 * it saw at start: it sends at most `WATCHDOG_WRITE_LINE - meter - reserve`. ti-api sizes the reserve from the measured
 * normal writes of the last split days (normalWriteReserve); this is its floor, the reserve until 3 split days exist,
 * and the reserve of a request that carries none.
 */
export const RECOVER_STEADY_RESERVE = 200_000;

/**
 * Job kinds whose chunks are backfill writes: metered like any write, and also counted in `budget.bulk_writes`
 * (control 0008), so `d1_writes - bulk_writes` is what the feeds, update jobs and first loads wrote. ti-api marks their
 * load messages `bulk` from the job row's kind, never from anything the sandbox wrote.
 */
export const BULK_WRITE_JOB_KINDS: readonly string[] = [
  'affected-backfill',
  'fix-commits-backfill',
  'fix-commits-backfill-cve',
];

/** At most this many split days (the latest before today) size the recovery reserve. */
export const NORMAL_WRITE_DAYS = 7;
/** Fewer split days than this and the reserve is the floor, RECOVER_STEADY_RESERVE. */
export const MIN_NORMAL_WRITE_DAYS = 3;
/** How far back ti-api looks for split days. */
export const NORMAL_WRITE_LOOKBACK_DAYS = 30;
/** The percentile of those days' normal writes the reserve is set to (nearest rank: over 7 days, the largest). */
export const NORMAL_WRITE_PERCENTILE = 0.95;
/**
 * The most the reserve can be, so one odd day cannot stop recovery: with it, a meter of 226,971 (19 Dec 2026) still
 * leaves 553,029 for the pass. Owner: recovery runs at about 1,000,000 a day.
 */
export const MAX_RECOVER_STEADY_RESERVE = 500_000;

export interface BudgetDay {
  day: string;
  d1Writes: number;
  /** null: a day from before backfill writes were counted apart (control 0008); it is not used. */
  bulkWrites: number | null;
}

export interface NormalWriteReserve {
  /** What the recovery pass leaves for the rest of today. */
  reserve: number;
  /** The percentile of the split days' normal writes; null when fewer than MIN_NORMAL_WRITE_DAYS were found. */
  percentile: number | null;
  /** The split days used, oldest first. */
  days: { day: string; normal: number }[];
}

/**
 * The reserve for normal writes. Only split days count (a `budget` row before today whose `bulk_writes` is not
 * NULL): a day from before control 0008 holds the backfill's writes too, so it measures the backfill, not the feeds.
 * Of the latest NORMAL_WRITE_DAYS split days, the NORMAL_WRITE_PERCENTILE (nearest rank) of `d1_writes -
 * bulk_writes`, clamped to RECOVER_STEADY_RESERVE..MAX_RECOVER_STEADY_RESERVE. Fewer than MIN_NORMAL_WRITE_DAYS
 * split days: RECOVER_STEADY_RESERVE. Pure.
 */
export function normalWriteReserve(rows: readonly BudgetDay[], today: string): NormalWriteReserve {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(today) || !Number.isFinite(Date.parse(`${today}T00:00:00Z`)))
    throw new RangeError(`not a UTC day: ${today}`);
  const days = rows
    .filter((r) => r.day < today && r.bulkWrites !== null)
    .sort((x, y) => (x.day < y.day ? -1 : x.day > y.day ? 1 : 0))
    .slice(-NORMAL_WRITE_DAYS)
    .map((r) => ({ day: r.day, normal: Math.max(0, r.d1Writes - (r.bulkWrites ?? 0)) }));
  if (days.length < MIN_NORMAL_WRITE_DAYS) return { reserve: RECOVER_STEADY_RESERVE, percentile: null, days };
  const sorted = days.map((d) => d.normal).sort((a, b) => a - b);
  const percentile = sorted[Math.ceil(NORMAL_WRITE_PERCENTILE * sorted.length) - 1] ?? 0;
  const reserve = Math.min(MAX_RECOVER_STEADY_RESERVE, Math.max(RECOVER_STEADY_RESERVE, percentile));
  return { reserve, percentile, days };
}

/**
 * The most the recovery pass may send today under the watchdog line: the line, less the meter as it starts, less the
 * reserve for the rest of the day's normal writes. Negative means none.
 */
export function recoverWatchdogRoom(meterAtStart: number, reserve: number = RECOVER_STEADY_RESERVE): number {
  return WATCHDOG_WRITE_LINE - reserve - meterAtStart;
}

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
 * only moves the line first-load stops at; the meter itself counts every write the same way. `bulk` (steady only: a
 * backfill job's chunk, BULK_WRITE_JOB_KINDS) also adds `n` to the day's `bulk_writes`, in the same statement.
 */
export async function reserveWrites(
  db: D1Database,
  n: number,
  priority: WritePriority,
  now: Date = new Date(),
  firstLoadCap: number = FIRST_LOAD_DAILY_CAP,
  bulk = false,
): Promise<boolean> {
  checkCap(firstLoadCap);
  checkCount(n, priority, firstLoadCap);
  if (bulk && priority !== 'steady') throw new RangeError('only steady writes can be bulk');
  if (n === 0) return true;
  const day = utcDay(now);
  if (priority === 'steady') {
    await db
      .prepare(
        bulk
          ? // A day not split yet (bulk_writes NULL, control 0008) stays NULL: NULL + n is NULL.
            'INSERT INTO budget (day, d1_writes, bulk_writes) VALUES (?1, ?2, ?2) ON CONFLICT (day) DO UPDATE SET d1_writes = d1_writes + excluded.d1_writes, bulk_writes = bulk_writes + excluded.bulk_writes'
          : 'INSERT INTO budget (day, d1_writes) VALUES (?1, ?2) ON CONFLICT (day) DO UPDATE SET d1_writes = d1_writes + excluded.d1_writes',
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

/**
 * What ti-api stamps into a recovery request: today's meter, and the reserve for the rest of the day's normal
 * writes, from the split days of the last NORMAL_WRITE_LOOKBACK_DAYS (normalWriteReserve). Read only.
 */
export async function recoverMeter(
  db: D1Database,
  now: Date = new Date(),
): Promise<{ meterAtStart: number; reserve: NormalWriteReserve }> {
  const today = utcDay(now);
  const from = utcDay(new Date(Date.parse(`${today}T00:00:00Z`) - NORMAL_WRITE_LOOKBACK_DAYS * 86_400_000));
  const res = await db
    .prepare('SELECT day, d1_writes, bulk_writes FROM budget WHERE day >= ?1 AND day <= ?2')
    .bind(from, today)
    .all<{ day: string; d1_writes: number; bulk_writes: number | null }>();
  const rows: BudgetDay[] = (res.results ?? []).map((r) => ({
    day: r.day,
    d1Writes: r.d1_writes,
    bulkWrites: r.bulk_writes,
  }));
  return {
    meterAtStart: rows.find((r) => r.day === today)?.d1Writes ?? 0,
    reserve: normalWriteReserve(rows, today),
  };
}
