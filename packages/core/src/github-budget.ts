/**
 * GitHub request guard (hard rule). A GitHub ban is very hard to lift, so every request MTI sends to a GitHub
 * host is reserved here first, in the `github_budget` / `github_stop` tables of ti_control:
 *
 *   - at most GITHUB_HOURLY_CAP requests per UTC hour, across every Worker;
 *   - none to a host while that host has an active stop;
 *   - a 429, a 403 that is a rate limit (`isRateLimit403`: X-RateLimit-Remaining 0, a Retry-After, or a body naming a
 *     rate limit), or any response naming a secondary rate limit, stops requests to the host that answered until the
 *     next UTC midnight (a larger Retry-After wins). There is no wait-and-retry. Any other 403 is about the one
 *     request (a blocked, DMCA'd or private repo, SSO): it stops nothing, and fails that request alone;
 *   - X-RateLimit-Remaining below GITHUB_STOP_AT_REMAINING of the limit stops every GitHub host until
 *     X-RateLimit-Reset: the token's budget is shared by every host the token goes to (api and raw).
 *
 * Stops are per host (`github_host_stop`, migration 0004): one 429 from raw.githubusercontent.com (per-IP
 * limits) must not stop api.github.com, whose token budget is separate. Until 0004 one row in `github_stop`
 * stopped every host; that table is no longer read or written.
 *
 * `packages/patterns/src/http.ts` calls this through `PatternContext.githubGuard` and also keeps at most
 * GITHUB_MAX_IN_FLIGHT requests in flight per process. These tables are written only here, never by the
 * generic writer (`NEVER_WRITTEN` in packages/db/src/table-info.ts). To clear a stuck stop, delete the
 * `github_host_stop` row for that host.
 */
import { utcDay } from './budget';

/**
 * Our own cap, one total across every GitHub host. 1,000 until 17 Dec 2026; the owner raised it to 4,000 once
 * raw-file requests carried the token (staging reached 1,000 in 12 hours while the token still had 4,489-4,906
 * of 5,000 left). GitHub's own budget is guarded separately by GITHUB_STOP_AT_REMAINING.
 */
export const GITHUB_HOURLY_CAP = 4000;
/**
 * The most one reader (a source, or a job such as `fix-reach`) may reserve in one UTC hour: a quarter of the cap.
 * On 18 Dec 2026 OpenSSF's backlog took all 4,000 requests of hour 00 and the reachability tick got none. With
 * this share one reader leaves at least 3,000 for the rest, and it is still three times the busiest steady need
 * of any one source (about 300 changed files a cycle on cvelistV5). A reader past its share stops for the hour and
 * resumes from its saved cursor on its next run.
 */
export const GITHUB_SOURCE_HOURLY_SHARE = 1000;
/**
 * The hour is split in two pools, both reserved atomically with the cap and the share (reserveGithub):
 *
 *   - file reads of the sources (a source reader's contents API or raw reads, GITHUB_FILE_KEYS) together get at most
 *     GITHUB_FILE_POOL. Three sources at their full share use all of it, so a fourth waits;
 *   - everything else (head SHA, compare and commit-list calls, `fix-reach`, a request with no reader) gets the
 *     other GITHUB_HOURLY_CAP - GITHUB_FILE_POOL (1,000), which file reads can never take.
 *
 * Before this split, nine git sources at 1,000 each could fill the hour, and `fix-reach` (which waits while the
 * hour is busy) and every source's head and compare call got nothing.
 */
export const GITHUB_FILE_POOL = 3000;
export const GITHUB_FLOOR_POOL = GITHUB_HOURLY_CAP - GITHUB_FILE_POOL;
/** Readers that are jobs, not sources: their requests are always in the floor pool. */
export const GITHUB_JOB_READERS: ReadonlySet<string> = new Set(['fix-reach']);
/** github_source_budget rows older than this are deleted (pruneGithubSourceBudget, from the daily watchdog). */
export const GITHUB_SOURCE_BUDGET_KEEP_DAYS = 3;
export const GITHUB_MAX_IN_FLIGHT = 2;
export const GITHUB_STOP_AT_REMAINING = 0.2;

/** The hosts the guard covers. A request to any other host is not touched. */
export const GITHUB_HOSTS: ReadonlySet<string> = new Set([
  'api.github.com',
  'github.com',
  'raw.githubusercontent.com',
  'codeload.github.com',
]);

/** When a low X-RateLimit-Remaining comes without a usable X-RateLimit-Reset: GitHub's window is one hour. */
const DEFAULT_RESET_MS = 3_600_000;
/** No single response can stop GitHub requests for longer than this (a forged or broken header stays bounded). */
const MAX_STOP_MS = 7 * 86_400_000;
const SECONDARY = /secondary rate limit|abuse detection/i;

/** True when an error body names GitHub's secondary rate limit (or its older "abuse detection" wording). */
export function namesSecondaryRateLimit(body: string | undefined): boolean {
  return body !== undefined && SECONDARY.test(body);
}

/** Any rate limit named in a body: the primary one ("API rate limit exceeded") as well as the secondary one. */
// Wordings seen or documented for GitHub limits, including the failed-login lockout ("Maximum number of login
// attempts exceeded"), which refuses the whole token: when in doubt, a 403 stops the host.
const ANY_RATE_LIMIT = /rate[ -]?limit|abuse detection|too many requests|login attempts/i;

/**
 * True when a 403 is GitHub limiting the rate, not refusing the one resource: X-RateLimit-Remaining `0`, any
 * Retry-After, or a body naming a rate limit (primary or secondary). Such a 403 stops the host; any other 403 (a
 * blocked, DMCA'd or private repo, SSO, a missing scope) fails only its own request. When unsure it says rate limit:
 * an unreadable remaining header that is present but not a number counts too.
 */
export function isRateLimit403(headers: Headers, body: string | undefined): boolean {
  if (headers.has('retry-after')) return true;
  const remaining = headers.get('x-ratelimit-remaining');
  if (remaining !== null && !(/^\s*\d+\s*$/.test(remaining) && Number(remaining) > 0)) return true;
  return body !== undefined && ANY_RATE_LIMIT.test(body);
}

/** True when a GitHub response stops its host (and fails the request as `github-budget`): see the file comment. */
export function stopsGithubHost(status: number, headers: Headers, body: string | undefined): boolean {
  if (status === 429) return true;
  if (status === 403) return isRateLimit403(headers, body);
  return status >= 400 && namesSecondaryRateLimit(body);
}

/** Every other GitHub host is guarded too: subdomains of these (gist., uploads., objects.…) included. */
const GITHUB_DOMAINS = ['github.com', 'githubusercontent.com'] as const;

/**
 * True for an http(s) URL on GitHub: one of GITHUB_HOSTS, or any host under github.com or
 * githubusercontent.com. A trailing dot (`github.com.`) is the same host. Anything unparsable is false.
 */
export function isGithubUrl(url: string): boolean {
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    const host = u.hostname.toLowerCase().replace(/\.+$/, '');
    return GITHUB_HOSTS.has(host) || GITHUB_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`));
  } catch {
    return false;
  }
}

/**
 * The host a stop is kept under: the lowercased hostname of a GitHub URL (see isGithubUrl), without trailing
 * dots. Null for anything that is not a GitHub URL.
 */
export function githubHostOf(url: string): string | null {
  if (!isGithubUrl(url)) return null;
  return new URL(url).hostname.toLowerCase().replace(/\.+$/, '');
}

/**
 * The key a stop on file reads through the contents API (`api.github.com/repos/{o}/{r}/contents/…`, used since
 * 18 Dec 2026 in place of raw.githubusercontent.com) is kept under. A 429 or secondary limit on a file read stops
 * further file reads only; the compare and head-SHA calls on api.github.com go on. A low remaining budget still
 * stops every key (`ALL_GITHUB_HOSTS`), since all of them spend the same token.
 */
export const GITHUB_CONTENTS_KEY = 'api.github.com-contents';
/** The stop keys of a file read: the contents API, or raw.githubusercontent.com without a token. */
export const GITHUB_FILE_KEYS: ReadonlySet<string> = new Set([
  GITHUB_CONTENTS_KEY,
  'raw.githubusercontent.com',
]);

/** True when a request by `reader` to stop key `host` is a source's file read (GITHUB_FILE_POOL). */
export function isSourceFileRead(host: string, reader?: string | null): boolean {
  return reader != null && !GITHUB_JOB_READERS.has(reader) && GITHUB_FILE_KEYS.has(host);
}
const CONTENTS_PATH = /^\/repos\/[^/]+\/[^/]+\/contents\//;

/** The key a stop for `url` is kept under: GITHUB_CONTENTS_KEY for a contents read, else githubHostOf. */
export function githubStopKeyOf(url: string): string | null {
  const host = githubHostOf(url);
  if (host !== 'api.github.com') return host;
  return CONTENTS_PATH.test(new URL(url).pathname) ? GITHUB_CONTENTS_KEY : host;
}

/** A host name safe to store and print: what githubHostOf and githubStopKeyOf return. */
const HOST_SHAPE = /^[a-z0-9.-]{1,100}$/;

/**
 * Why a reservation was refused: the hour's cap (or the floor pool), the reader's own share, the sources' file pool
 * (all three pace the reader: it resumes later), or a stop on the host (a real GitHub refusal).
 */
export type GithubRefusal = 'hour-cap' | 'source-share' | 'file-pool' | 'stopped';

/** The calls http.ts makes. The collector builds one over DB_CONTROL with `githubGuardFor`. */
export interface GithubGuard {
  /** False means the request to `host` must not be sent. */
  reserve(now: Date, host: string): Promise<boolean>;
  /** After a refused `reserve`: why. A guard without it is read as `stopped`. */
  refusal?(now: Date, host: string): Promise<GithubRefusal>;
  /** `body` is a short piece of an error response's body, when one was read. `host` answered. */
  record(status: number, headers: Headers, now: Date, body: string | undefined, host: string): Promise<void>;
}

export interface GithubStop {
  until: string;
  reason: string;
}

/** UTC 'YYYY-MM-DDTHH'. */
export function utcHour(now: Date): string {
  return now.toISOString().slice(0, 13);
}

function nextUtcMidnight(now: Date): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1));
}

function intHeader(headers: Headers, name: string): number | null {
  const raw = headers.get(name);
  if (raw === null || !/^\s*\d+\s*$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) ? n : null;
}

/** Retry-After as an absolute time: seconds or an HTTP date. Null when absent or unreadable. */
function retryAfterUntil(headers: Headers, now: Date): Date | null {
  const raw = headers.get('retry-after');
  if (raw === null) return null;
  const trimmed = raw.trim();
  if (/^\d+$/.test(trimmed)) return new Date(now.getTime() + Math.min(Number(trimmed) * 1000, MAX_STOP_MS));
  const at = Date.parse(trimmed);
  return Number.isNaN(at) ? null : new Date(Math.max(at, now.getTime()));
}

/**
 * Whether this response stops GitHub requests, and until when. Pure: http.ts uses it for the per-process stop
 * and `recordGithubResponse` for the shared one. The latest `until` of the rules that apply wins.
 */
export function githubStopFor(
  status: number,
  headers: Headers,
  now: Date,
  body?: string,
  host?: string,
): GithubStop | null {
  return pick(findStops(status, headers, now, body), now, host);
}

/**
 * The two stops a response can ask for: `host` (a 429, a rate-limit 403, a secondary rate limit or a Retry-After, from the
 * host that answered) and `all` (GitHub's remaining budget for the token running low: every host).
 */
export function githubStopsFor(
  status: number,
  headers: Headers,
  now: Date,
  body: string | undefined,
  host: string,
): { host: GithubStop | null; all: GithubStop | null } {
  const found = findStops(status, headers, now, body);
  const all = pick(
    found.filter((f) => f.all),
    now,
    host,
  );
  if (all) all.reason = `${all.reason} (every GitHub host: they share the token)`;
  return {
    host: pick(
      found.filter((f) => !f.all),
      now,
      host,
    ),
    all,
  };
}

/** The key under which a stop for every GitHub host is kept (in github_host_stop and in http.ts). */
export const ALL_GITHUB_HOSTS = '*';

interface Found {
  until: Date;
  reason: string;
  /** True for a stop on every host (low remaining budget). */
  all: boolean;
}

/** The latest `until` of `found`, kept within MAX_STOP_MS, with the answering host named in the reason. */
function pick(found: Found[], now: Date, host?: string): GithubStop | null {
  if (found.length === 0) return null;
  const last = found.reduce((a, b) => (b.until.getTime() > a.until.getTime() ? b : a));
  const until = Math.min(last.until.getTime(), now.getTime() + MAX_STOP_MS);
  const reason = host !== undefined && HOST_SHAPE.test(host) ? `${last.reason} from ${host}` : last.reason;
  return { until: new Date(until).toISOString(), reason };
}

function findStops(status: number, headers: Headers, now: Date, body?: string): Found[] {
  const found: Found[] = [];
  if (status === 429 || (status === 403 && isRateLimit403(headers, body)))
    found.push({ until: nextUtcMidnight(now), reason: `status ${status}`, all: false });
  else if (namesSecondaryRateLimit(body))
    found.push({ until: nextUtcMidnight(now), reason: 'secondary rate limit', all: false });
  const ra = retryAfterUntil(headers, now);
  if (ra) found.push({ until: ra, reason: `retry-after (status ${status})`, all: false });
  const remaining = intHeader(headers, 'x-ratelimit-remaining');
  const limit = intHeader(headers, 'x-ratelimit-limit');
  if (remaining !== null && limit !== null && limit > 0 && remaining < GITHUB_STOP_AT_REMAINING * limit) {
    const reset = intHeader(headers, 'x-ratelimit-reset');
    const resetMs =
      reset !== null && reset * 1000 > now.getTime()
        ? Math.min(reset * 1000, now.getTime() + MAX_STOP_MS)
        : now.getTime() + DEFAULT_RESET_MS;
    found.push({
      until: new Date(resetMs),
      reason: `rate limit remaining ${remaining} of ${limit}`,
      all: true,
    });
  }
  return found;
}

/**
 * Rows a reservation can write: the hour row (first request of the hour) and its count. Counted even when the
 * reservation is refused (a slight overcount, at most two units per refused call): http.ts stops asking once
 * a request is refused, since the step fails with `github-budget`.
 */
const RESERVE_WRITES = 2;

/**
 * The guard's own ti_control writes go through the daily D1 write meter (`budget`, steady priority: counted,
 * never blocked), in the same batch as the writes they count. The SQL is reserveWrites' steady statement.
 */
function meterGuardWrites(db: D1Database, n: number, now: Date): D1PreparedStatement {
  return db
    .prepare(
      'INSERT INTO budget (day, d1_writes) VALUES (?1, ?2) ON CONFLICT (day) DO UPDATE SET d1_writes = d1_writes + excluded.d1_writes',
    )
    .bind(utcDay(now), n);
}

/**
 * Reserves one GitHub request to `host` for this UTC hour. False, and nothing counted, while that host has an
 * active stop, when the hour already has GITHUB_HOURLY_CAP (one cap across every host), or, when `reader` is given,
 * when that reader already has GITHUB_SOURCE_HOURLY_SHARE this hour. The checks and the counts are one batch (one
 * D1 transaction), so two Workers can never both take the last slot.
 */
export async function reserveGithub(
  db: D1Database,
  now: Date,
  host: string,
  reader?: string,
): Promise<boolean> {
  const hour = utcHour(now);
  const who = reader?.slice(0, 100) ?? null;
  const file = isSourceFileRead(host, who) ? 1 : 0;
  const [, , res] = await db.batch([
    db.prepare('INSERT INTO github_budget (hour) VALUES (?1) ON CONFLICT (hour) DO NOTHING').bind(hour),
    db
      .prepare(
        'INSERT INTO github_source_budget (hour, source_id) SELECT ?1, ?2 WHERE ?2 IS NOT NULL ON CONFLICT DO NOTHING',
      )
      .bind(hour, who),
    // One statement checks the cap, the stop, the pool the request is in and the reader's share, and counts it.
    db
      .prepare(
        `UPDATE github_budget SET requests = requests + 1, file_requests = file_requests + ?7
         WHERE hour = ?1 AND requests + 1 <= ?2
           AND NOT EXISTS (SELECT 1 FROM github_host_stop WHERE host IN (?4, '*') AND until > ?3)
           AND (CASE WHEN ?7 = 1 THEN file_requests + 1 <= ?8 ELSE requests - file_requests + 1 <= ?9 END)
           AND (?5 IS NULL OR (SELECT requests FROM github_source_budget WHERE hour = ?1 AND source_id = ?5) + 1 <= ?6)`,
      )
      .bind(
        hour,
        GITHUB_HOURLY_CAP,
        now.toISOString(),
        host,
        who,
        GITHUB_SOURCE_HOURLY_SHARE,
        file,
        GITHUB_FILE_POOL,
        GITHUB_FLOOR_POOL,
      ),
    // Counts the reader only when the statement above reserved (changes() is that UPDATE's row count).
    db
      .prepare(
        'UPDATE github_source_budget SET requests = requests + 1 WHERE hour = ?1 AND source_id = ?2 AND changes() > 0',
      )
      .bind(hour, who),
    meterGuardWrites(db, RESERVE_WRITES + (who ? 2 : 0), now),
  ]);
  return (res?.meta.changes ?? 0) > 0;
}

/** Why `reserveGithub` refused: a stop first (a real refusal), then the reader's share, then the hour's cap. */
export async function githubRefusal(
  db: D1Database,
  now: Date,
  host: string,
  reader?: string,
): Promise<GithubRefusal> {
  const hour = utcHour(now);
  const row = await db
    .prepare(
      `SELECT EXISTS (SELECT 1 FROM github_host_stop WHERE host IN (?2, '*') AND until > ?3) AS stopped,
         (SELECT requests FROM github_source_budget WHERE hour = ?1 AND source_id = ?4) AS mine,
         (SELECT file_requests FROM github_budget WHERE hour = ?1) AS files`,
    )
    .bind(hour, host, now.toISOString(), reader?.slice(0, 100) ?? null)
    .first<{ stopped: number; mine: number | null; files: number | null }>();
  if (row?.stopped) return 'stopped';
  if ((row?.mine ?? 0) >= GITHUB_SOURCE_HOURLY_SHARE) return 'source-share';
  if (isSourceFileRead(host, reader) && (row?.files ?? 0) >= GITHUB_FILE_POOL) return 'file-pool';
  return 'hour-cap';
}

/**
 * Deletes github_source_budget rows older than GITHUB_SOURCE_BUDGET_KEEP_DAYS (the share only reads the current hour)
 * and meters what it deleted. Returns the number of rows deleted. Called by the daily watchdog.
 */
export async function pruneGithubSourceBudget(db: D1Database, now: Date): Promise<number> {
  const before = utcHour(new Date(now.getTime() - GITHUB_SOURCE_BUDGET_KEEP_DAYS * 86_400_000));
  const res = await db.prepare('DELETE FROM github_source_budget WHERE hour < ?1').bind(before).run();
  const n = res.meta.changes ?? 0;
  if (n > 0) await meterGuardWrites(db, n, now).run();
  return n;
}

/**
 * Stores the last X-RateLimit-Remaining/Limit seen this hour and, when the response calls for it, stops the
 * host that answered. A host's stop is only ever extended: a later, shorter one never replaces it. Returns the
 * stop this response asked for, or null.
 */
export async function recordGithubResponse(
  db: D1Database,
  status: number,
  headers: Headers,
  now: Date,
  body: string | undefined,
  host: string,
): Promise<GithubStop | null> {
  const stmts: D1PreparedStatement[] = [];
  const remaining = intHeader(headers, 'x-ratelimit-remaining');
  const limit = intHeader(headers, 'x-ratelimit-limit');
  if (remaining !== null && limit !== null) {
    stmts.push(
      db
        .prepare(
          `INSERT INTO github_budget (hour, rate_remaining, rate_limit) VALUES (?1, ?2, ?3)
           ON CONFLICT (hour) DO UPDATE SET rate_remaining = excluded.rate_remaining,
             rate_limit = excluded.rate_limit`,
        )
        .bind(utcHour(now), remaining, limit),
    );
  }
  const stops = githubStopsFor(status, headers, now, body, host);
  for (const [key, stop] of [
    [host.slice(0, 100), stops.host],
    [ALL_GITHUB_HOSTS, stops.all],
  ] as const) {
    if (!stop) continue;
    stmts.push(
      db
        .prepare(
          `INSERT INTO github_host_stop (host, until, reason, at) VALUES (?1, ?2, ?3, ?4)
           ON CONFLICT (host) DO UPDATE SET until = excluded.until, reason = excluded.reason, at = excluded.at
           WHERE excluded.until > github_host_stop.until`,
        )
        .bind(key, stop.until, stop.reason.slice(0, 200), now.toISOString()),
    );
  }
  const stop = githubStopFor(status, headers, now, body, host);
  if (stmts.length > 0) await db.batch([...stmts, meterGuardWrites(db, stmts.length, now)]);
  return stop;
}

/**
 * The guard http.ts calls, over ti_control. `reader` (a source id, or a job's key such as `fix-reach`) is held to
 * GITHUB_SOURCE_HOURLY_SHARE an hour.
 */
export function githubGuardFor(db: D1Database, reader?: string): GithubGuard {
  return {
    reserve: (now, host) => reserveGithub(db, now, host, reader),
    refusal: (now, host) => githubRefusal(db, now, host, reader),
    record: async (status, headers, now, body, host) => {
      await recordGithubResponse(db, status, headers, now, body, host);
    },
  };
}

export interface GithubUsage {
  day: string;
  /** GitHub requests reserved so far this UTC day. */
  requestsToday: number;
  /** The most reserved in any one hour today. */
  busiestHour: number;
  hourlyCap: number;
  /** The last X-RateLimit-* GitHub sent today, or null. */
  rateRemaining: number | null;
  rateLimit: number | null;
  /** The active host stop that ends last, or null. */
  stop: { until: string; reason: string; at: string; host: string } | null;
  /** Every active host stop, the one that ends last first. */
  stops: { until: string; reason: string; at: string; host: string }[];
}

/** Today's GitHub use and any active stop, for /ops and the watchdog. Read only. */
export async function githubUsage(db: D1Database, now: Date = new Date()): Promise<GithubUsage> {
  const day = utcDay(now);
  const [totals, last, stop] = await db.batch<Record<string, unknown>>([
    db
      .prepare(
        `SELECT COALESCE(SUM(requests), 0) AS total, COALESCE(MAX(requests), 0) AS busiest
         FROM github_budget WHERE substr(hour, 1, 10) = ?1`,
      )
      .bind(day),
    db
      .prepare(
        `SELECT rate_remaining, rate_limit FROM github_budget
         WHERE substr(hour, 1, 10) = ?1 AND rate_limit IS NOT NULL ORDER BY hour DESC LIMIT 1`,
      )
      .bind(day),
    db
      .prepare(
        'SELECT host, until, reason, at FROM github_host_stop WHERE until > ?1 ORDER BY until DESC, host LIMIT 20',
      )
      .bind(now.toISOString()),
  ]);
  const t = (totals?.results[0] ?? {}) as { total?: number; busiest?: number };
  const r = last?.results[0] as { rate_remaining: number | null; rate_limit: number | null } | undefined;
  const stops = ((stop?.results ?? []) as { host: string; until: string; reason: string; at: string }[]).map(
    (s) => ({ until: s.until, reason: s.reason, at: s.at, host: s.host }),
  );
  return {
    day,
    requestsToday: t.total ?? 0,
    busiestHour: t.busiest ?? 0,
    hourlyCap: GITHUB_HOURLY_CAP,
    rateRemaining: r?.rate_remaining ?? null,
    rateLimit: r?.rate_limit ?? null,
    stop: stops[0] ?? null,
    stops,
  };
}
