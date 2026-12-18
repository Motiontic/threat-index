/**
 * A request budget shared by every source that calls one rate-limited service. NVD allows 5 requests per rolling
 * 30 s without a key (50 with one) across its whole API, so `nvd` (CVE API) and `cpe-dictionary` (CPE API) must
 * share it: spacing each source's own steps (http.ts, `rateLimit.perMinute`) lets two sources together go over.
 *
 * A source opts in with `rateLimit.shared` (a group name). Each request first takes a slot in the group's current
 * 30 s window in ti_control (`rate_budget`), at most `perMinute / 2` per window across every Worker. A full window
 * answers with the time to wait for the next one. The count is one upsert, so two Workers can never both take the
 * last slot. Written only here, never by the generic writer (`NEVER_WRITTEN` in packages/db/src/table-info.ts).
 */
import { utcDay } from './budget';

export const RATE_WINDOW_MS = 30_000;
/** rate_budget rows older than this are deleted (pruneRateBudget, from the daily watchdog). */
export const RATE_BUDGET_KEEP_MS = 86_400_000;

/** What http.ts calls. `take` answers 0 when a slot was taken, or how long to wait for the next window. */
export interface RateGuard {
  take(group: string, perWindow: number, now: Date): Promise<number>;
}

/** The slots one window allows for a source paced at `perMinute`: half its minute, at least one. */
export function perWindowOf(perMinute: number): number {
  return Math.max(1, Math.floor((perMinute * RATE_WINDOW_MS) / 60_000));
}

/** The start of the 30 s window `now` falls in, in ms. */
export function windowStart(now: Date): number {
  return Math.floor(now.getTime() / RATE_WINDOW_MS) * RATE_WINDOW_MS;
}

export async function takeRateSlot(
  db: D1Database,
  group: string,
  perWindow: number,
  now: Date,
): Promise<number> {
  const start = windowStart(now);
  const [res] = await db.batch([
    db
      .prepare(
        `INSERT INTO rate_budget (grp, window_start, requests) VALUES (?1, ?2, 1)
         ON CONFLICT (grp, window_start) DO UPDATE SET requests = requests + 1 WHERE requests < ?3
         RETURNING requests`,
      )
      .bind(group.slice(0, 100), start, perWindow),
    // The guard's own write goes through the daily D1 write meter, steady priority (counted, never blocked).
    db
      .prepare(
        'INSERT INTO budget (day, d1_writes) VALUES (?1, 1) ON CONFLICT (day) DO UPDATE SET d1_writes = d1_writes + 1',
      )
      .bind(utcDay(now)),
  ]);
  const taken = (res?.results?.length ?? 0) > 0;
  return taken ? 0 : Math.max(1, start + RATE_WINDOW_MS - now.getTime());
}

export function rateGuardFor(db: D1Database): RateGuard {
  return { take: (group, perWindow, now) => takeRateSlot(db, group, perWindow, now) };
}

/** Deletes windows older than RATE_BUDGET_KEEP_MS. Returns how many rows went. */
export async function pruneRateBudget(db: D1Database, now: Date): Promise<number> {
  const r = await db
    .prepare('DELETE FROM rate_budget WHERE window_start < ?1')
    .bind(now.getTime() - RATE_BUDGET_KEEP_MS)
    .run();
  return r.meta?.changes ?? 0;
}
