import { env } from 'cloudflare:workers';
import { GITHUB_HOURLY_CAP, githubUsage, recordGithubResponse, reserveGithub } from '@ti/core/github-budget';
import { beforeEach, describe, expect, it } from 'vitest';

const db = env.DB_CONTROL;
const NOW = new Date('2026-12-04T10:15:00.000Z');
const MIDNIGHT = '2026-12-05T00:00:00.000Z';
const requests = async (hour = '2026-12-04T10') =>
  (
    await db
      .prepare('SELECT requests AS n FROM github_budget WHERE hour = ?1')
      .bind(hour)
      .first<{ n: number }>()
  )?.n;

beforeEach(async () => {
  await db.batch([db.prepare('DELETE FROM github_budget'), db.prepare('DELETE FROM github_stop')]);
});

describe('github guard on real D1 (control 0003)', () => {
  // protects=AC14 on real SQL: the cap UPDATE stops at 1,000 even when many reservations race;
  // fails_when=parallel reservations pass the cap, or the count ends above 1,000;
  // no_claim=behaviour across separate D1 replicas (D1 has one primary that serialises writes).
  it('parallel reservations never pass the hourly cap', async () => {
    await db.prepare("INSERT INTO github_budget (hour, requests) VALUES ('2026-12-04T10', 990)").run();
    const got = await Promise.all(Array.from({ length: 30 }, () => reserveGithub(db, NOW)));
    expect(got.filter(Boolean)).toHaveLength(GITHUB_HOURLY_CAP - 990);
    expect(await requests()).toBe(GITHUB_HOURLY_CAP);
  });

  // protects=AC14 on real SQL: a 403 writes the stop row and the NOT EXISTS clause refuses reservations;
  // a later, shorter stop does not replace it;
  // fails_when=the upsert shortens the stop, or a reservation passes while it is active;
  // no_claim=http.ts behaviour (patterns tests).
  it('a 403 stop refuses reservations until midnight and is never shortened', async () => {
    expect(await reserveGithub(db, NOW)).toBe(true);
    await recordGithubResponse(db, 403, new Headers(), NOW);
    await recordGithubResponse(
      db,
      200,
      new Headers({ 'x-ratelimit-remaining': '1', 'x-ratelimit-limit': '5000' }),
      new Date('2026-12-04T10:20:00.000Z'),
    );
    expect(await db.prepare('SELECT until, reason FROM github_stop').first()).toEqual({
      until: MIDNIGHT,
      reason: 'status 403',
    });
    expect(await reserveGithub(db, NOW)).toBe(false);
    expect(await requests()).toBe(1);
    expect(await reserveGithub(db, new Date(MIDNIGHT))).toBe(true);
  });

  // protects=the migration's CHECK keeps github_stop to one row; githubUsage reads the real tables;
  // fails_when=a second stop row can be inserted, or usage sums another day;
  // no_claim=/ops renders it.
  it('keeps one stop row and reports usage', async () => {
    await expect(
      db.prepare("INSERT INTO github_stop (id, until, reason, at) VALUES (2, 'x', 'y', 'z')").run(),
    ).rejects.toThrow();
    await db.batch([
      db.prepare("INSERT INTO github_budget (hour, requests) VALUES ('2026-12-03T23', 500)"),
      db.prepare(
        "INSERT INTO github_budget (hour, requests, rate_remaining, rate_limit) VALUES ('2026-12-04T09', 12, 4800, 5000)",
      ),
    ]);
    await reserveGithub(db, NOW);
    expect(await githubUsage(db, NOW)).toEqual({
      day: '2026-12-04',
      requestsToday: 13,
      busiestHour: 12,
      hourlyCap: GITHUB_HOURLY_CAP,
      rateRemaining: 4800,
      rateLimit: 5000,
      stop: null,
    });
  });
});
