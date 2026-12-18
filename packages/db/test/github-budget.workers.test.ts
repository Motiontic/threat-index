import { env } from 'cloudflare:workers';
import {
  GITHUB_CONTENTS_KEY,
  GITHUB_FILE_POOL,
  GITHUB_FLOOR_POOL,
  GITHUB_HOURLY_CAP,
  GITHUB_SOURCE_HOURLY_SHARE,
  githubRefusal,
  githubUsage,
  pruneGithubSourceBudget,
  recordGithubResponse,
  reserveGithub,
} from '@ti/core/github-budget';
import { beforeEach, describe, expect, it } from 'vitest';

const db = env.DB_CONTROL;
const NOW = new Date('2026-12-04T10:15:00.000Z');
const MIDNIGHT = '2026-12-05T00:00:00.000Z';
const API = 'api.github.com';
const RAW = 'raw.githubusercontent.com';
const requests = async (hour = '2026-12-04T10') =>
  (
    await db
      .prepare('SELECT requests AS n FROM github_budget WHERE hour = ?1')
      .bind(hour)
      .first<{ n: number }>()
  )?.n;

beforeEach(async () => {
  await db.batch([
    db.prepare('DELETE FROM github_budget'),
    db.prepare('DELETE FROM github_stop'),
    db.prepare('DELETE FROM github_host_stop'),
    db.prepare('DELETE FROM github_source_budget'),
  ]);
});

describe('github guard on real D1 (control 0003, 0004)', () => {
  // protects=the 18 Dec 2026 starvation (OpenSSF took all 4,000 of hour 00), on real SQL (control 0006): a reader
  // is held to its share even when its reservations race, a refused call is not counted (changes() in the batch),
  // and other readers keep reserving; fails_when=a reader passes GITHUB_SOURCE_HOURLY_SHARE, the reader's count
  // differs from what was granted, or another reader is refused; no_claim=the http.ts outcome (patterns tests).
  it('holds a reader to its share under parallel reservations, and others keep reserving', async () => {
    const OSSF = 'openssf-malicious-packages';
    const tries = GITHUB_SOURCE_HOURLY_SHARE + 40;
    const results = await Promise.all(
      Array.from({ length: tries }, () => reserveGithub(db, NOW, GITHUB_CONTENTS_KEY, OSSF)),
    );
    expect(results.filter(Boolean)).toHaveLength(GITHUB_SOURCE_HOURLY_SHARE);
    const mine = await db
      .prepare('SELECT requests FROM github_source_budget WHERE hour = ?1 AND source_id = ?2')
      .bind('2026-12-04T10', OSSF)
      .first<{ requests: number }>();
    expect(mine?.requests).toBe(GITHUB_SOURCE_HOURLY_SHARE);
    expect(await requests()).toBe(GITHUB_SOURCE_HOURLY_SHARE);
    expect(await githubRefusal(db, NOW, GITHUB_CONTENTS_KEY, OSSF)).toBe('source-share');
    expect(await reserveGithub(db, NOW, API, 'cve-list')).toBe(true);
    expect(await reserveGithub(db, NOW, API)).toBe(true);
    expect(await requests()).toBe(GITHUB_SOURCE_HOURLY_SHARE + 2);
    await recordGithubResponse(db, 429, new Headers(), NOW, undefined, API);
    expect(await githubRefusal(db, NOW, API, 'cve-list')).toBe('stopped');
  });

  // protects=the #95 review: busy sources cannot starve fix-reach or other sources' head and compare calls. Source
  // file reads race for GITHUB_FILE_POOL and never pass it; the floor stays open; fails_when=file reads pass the
  // pool, take any of the floor, or a floor request is refused while the floor has room; no_claim=fix-reach's own
  // ceiling (fix-reach.test.ts).
  it('three busy sources racing for file reads stop at the file pool and leave the floor to fix-reach', async () => {
    const busy = ['openssf-malicious-packages', 'cve-list', 'github-advisory-database'];
    // The hour already holds 2,900 file reads (fewer parallel batches keep the test inside its time limit); the busy
    // sources race 400 more for the last 100 slots of the pool.
    await db
      .prepare("INSERT INTO github_budget (hour, requests, file_requests) VALUES ('2026-12-04T10', ?1, ?1)")
      .bind(GITHUB_FILE_POOL - 100)
      .run();
    const got = await Promise.all(
      Array.from({ length: 400 }, (_, i) =>
        reserveGithub(db, NOW, GITHUB_CONTENTS_KEY, busy[i % 3] ?? 'cve-list'),
      ),
    );
    expect(got.filter(Boolean)).toHaveLength(100);
    expect(await reserveGithub(db, NOW, GITHUB_CONTENTS_KEY, 'poc-in-github')).toBe(false);
    expect(await githubRefusal(db, NOW, GITHUB_CONTENTS_KEY, 'poc-in-github')).toBe('file-pool');
    const floor = await Promise.all(
      Array.from({ length: 150 }, (_, i) =>
        reserveGithub(db, NOW, API, i % 2 ? 'fix-reach' : 'poc-in-github'),
      ),
    );
    expect(floor.every(Boolean)).toBe(true);
    const row = await db
      .prepare('SELECT requests, file_requests FROM github_budget WHERE hour = ?1')
      .bind('2026-12-04T10')
      .first<{ requests: number; file_requests: number }>();
    expect(row).toEqual({ requests: GITHUB_FILE_POOL + 150, file_requests: GITHUB_FILE_POOL });
    expect(GITHUB_FLOOR_POOL).toBe(1000);
  });

  it('prunes source shares older than three days', async () => {
    await reserveGithub(db, new Date('2026-12-01T09:00:00.000Z'), API, 'cve-list');
    await reserveGithub(db, NOW, API, 'cve-list');
    expect(await pruneGithubSourceBudget(db, NOW)).toBe(1);
    const left = await db.prepare('SELECT hour FROM github_source_budget').all<{ hour: string }>();
    expect(left.results.map((r) => r.hour)).toEqual(['2026-12-04T10']);
  });

  // protects=AC14 on real SQL: the cap UPDATE stops at 4,000 even when many reservations race;
  // fails_when=parallel reservations pass the cap, or the count ends above 4,000;
  // no_claim=behaviour across separate D1 replicas (D1 has one primary that serialises writes).
  it('parallel reservations never pass the hourly cap', async () => {
    await db
      .prepare("INSERT INTO github_budget (hour, requests, file_requests) VALUES ('2026-12-04T10', ?1, ?2)")
      .bind(GITHUB_HOURLY_CAP - 10, GITHUB_FILE_POOL)
      .run();
    const got = await Promise.all(
      Array.from({ length: 30 }, (_, i) => reserveGithub(db, NOW, i % 2 ? API : RAW)),
    );
    expect(GITHUB_HOURLY_CAP).toBe(4000);
    expect(got.filter(Boolean)).toHaveLength(10);
    expect(await requests()).toBe(GITHUB_HOURLY_CAP);
  });

  // protects=AC14 on real SQL: a rate-limit 403 writes the host's stop row and the NOT EXISTS clause refuses that
  // host; a later, shorter stop does not replace it; another host keeps reserving (per-host rule, 17 Dec 2026); a
  // 403 about one repo (not a rate limit) writes no stop row;
  // fails_when=the upsert shortens the stop, a reservation to that host passes while it is active, the stop
  // refuses another host, or a permission 403 stops the host; no_claim=http.ts behaviour (patterns tests).
  it('a rate-limit 403 stop refuses that host until midnight, is never shortened, and leaves other hosts open', async () => {
    expect(await reserveGithub(db, NOW, API)).toBe(true);
    const blocked = '{"message":"Repository access blocked"}';
    expect(
      await recordGithubResponse(
        db,
        403,
        new Headers({ 'x-ratelimit-remaining': '4999' }),
        NOW,
        blocked,
        API,
      ),
    ).toBeNull();
    expect((await db.prepare('SELECT COUNT(*) AS n FROM github_host_stop').first<{ n: number }>())?.n).toBe(
      0,
    );
    expect(await reserveGithub(db, NOW, RAW)).toBe(true);
    await recordGithubResponse(db, 403, new Headers({ 'x-ratelimit-remaining': '0' }), NOW, undefined, RAW);
    // A later, shorter stop on the same host (Retry-After 60 s) does not replace the day stop.
    await recordGithubResponse(
      db,
      429,
      new Headers({ 'retry-after': '60' }),
      new Date('2026-12-04T10:20:00.000Z'),
      undefined,
      RAW,
    );
    expect(await db.prepare('SELECT host, until, reason FROM github_host_stop').all()).toMatchObject({
      results: [{ host: RAW, until: MIDNIGHT, reason: `status 403 from ${RAW}` }],
    });
    expect(await reserveGithub(db, NOW, RAW)).toBe(false);
    expect(await requests()).toBe(2);
    expect(await reserveGithub(db, NOW, API)).toBe(true);
    expect(await requests()).toBe(3);
    expect(await reserveGithub(db, new Date(MIDNIGHT), RAW)).toBe(true);
  });

  // protects=a low X-RateLimit-Remaining stops every GitHub host on real SQL (row '*'), until the reset;
  // fails_when=the low-budget stop leaves another host open, or outlasts the reset;
  // no_claim=GitHub's headers are accurate.
  it('a low remaining budget stops every host until the reset', async () => {
    const reset = Math.floor(Date.parse('2026-12-04T10:47:00.000Z') / 1000);
    await recordGithubResponse(
      db,
      200,
      new Headers({
        'x-ratelimit-remaining': '900',
        'x-ratelimit-limit': '5000',
        'x-ratelimit-reset': String(reset),
      }),
      NOW,
      undefined,
      API,
    );
    expect(await db.prepare('SELECT host, until FROM github_host_stop').all()).toMatchObject({
      results: [{ host: '*', until: '2026-12-04T10:47:00.000Z' }],
    });
    expect(await reserveGithub(db, NOW, API)).toBe(false);
    expect(await reserveGithub(db, NOW, RAW)).toBe(false);
    expect(await reserveGithub(db, new Date('2026-12-04T10:47:00.000Z'), RAW)).toBe(true);
  });

  // protects=one stop row per host; githubUsage reads the real tables and lists active host stops;
  // fails_when=a host gets two rows, or usage sums another day, or an expired stop is listed;
  // no_claim=/ops renders it.
  it('keeps one stop row per host and reports usage', async () => {
    await db
      .prepare("INSERT INTO github_host_stop (host, until, reason, at) VALUES (?1, 'x', 'y', 'z')")
      .bind(RAW)
      .run();
    await expect(
      db
        .prepare("INSERT INTO github_host_stop (host, until, reason, at) VALUES (?1, 'x2', 'y', 'z')")
        .bind(RAW)
        .run(),
    ).rejects.toThrow();
    await db.prepare('DELETE FROM github_host_stop').run();
    await db.batch([
      db.prepare("INSERT INTO github_budget (hour, requests) VALUES ('2026-12-03T23', 500)"),
      db.prepare(
        "INSERT INTO github_budget (hour, requests, rate_remaining, rate_limit) VALUES ('2026-12-04T09', 12, 4800, 5000)",
      ),
    ]);
    await reserveGithub(db, NOW, API);
    expect(await githubUsage(db, NOW)).toEqual({
      day: '2026-12-04',
      requestsToday: 13,
      busiestHour: 12,
      hourlyCap: GITHUB_HOURLY_CAP,
      rateRemaining: 4800,
      rateLimit: 5000,
      stop: null,
      stops: [],
    });
    await recordGithubResponse(db, 429, new Headers(), NOW, undefined, RAW);
    expect((await githubUsage(db, NOW)).stops).toEqual([
      { host: RAW, until: MIDNIGHT, reason: `status 429 from ${RAW}`, at: NOW.toISOString() },
    ]);
  });
});
