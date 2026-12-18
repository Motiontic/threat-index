import { describe, expect, it } from 'vitest';
import {
  GITHUB_CONTENTS_KEY,
  GITHUB_FILE_POOL,
  GITHUB_FLOOR_POOL,
  GITHUB_HOURLY_CAP,
  GITHUB_MAX_IN_FLIGHT,
  GITHUB_SOURCE_BUDGET_KEEP_DAYS,
  GITHUB_SOURCE_HOURLY_SHARE,
  GITHUB_STOP_AT_REMAINING,
  githubGuardFor,
  githubHostOf,
  githubRefusal,
  githubStopFor,
  githubStopKeyOf,
  githubUsage,
  isGithubUrl,
  isRateLimit403,
  pruneGithubSourceBudget,
  recordGithubResponse,
  reserveGithub,
  utcHour,
} from './github-budget';

/**
 * A fake D1 that understands exactly the statements github-budget.ts sends, over two in-memory tables, and
 * throws on any other SQL. It models the SQL's meaning, not SQLite: the real statements run against D1 in
 * packages/db/test/github-budget.workers.test.ts (Workers pool, CI).
 */
interface HourRow {
  requests: number;
  file_requests?: number;
  rate_remaining: number | null;
  rate_limit: number | null;
}
interface StopRow {
  until: string;
  reason: string;
  at: string;
}

class FakeD1 {
  hours = new Map<string, HourRow>();
  /** github_host_stop, by host. */
  stops = new Map<string, StopRow>();
  /** github_source_budget, by `hour|source`. */
  shares = new Map<string, number>();
  /** changes() of the last write, as SQLite keeps it per connection. */
  lastChanges = 0;
  statements = 0;
  metered = 0;

  prepare(sql: string) {
    // biome-ignore lint/complexity/noUselessThisAlias: the statement closes over the database
    const db = this;
    const norm = sql.replace(/\s+/g, ' ').trim();
    let args: unknown[] = [];
    const stmt = {
      bind(...a: unknown[]) {
        args = a;
        return stmt;
      },
      exec: () => db.exec(norm, args),
      run: async () => db.exec(norm, args),
      all: async () => db.exec(norm, args),
      first: async () => db.exec(norm, args).results[0] ?? null,
    };
    return stmt;
  }

  async batch(stmts: { exec(): unknown }[]) {
    return stmts.map((s) => s.exec());
  }

  exec(sql: string, a: unknown[]): { results: Record<string, unknown>[]; meta: { changes: number } } {
    this.statements++;
    const out = this.exec1(sql, a);
    if (!sql.startsWith('SELECT')) this.lastChanges = out.meta.changes;
    return out;
  }

  exec1(sql: string, a: unknown[]): { results: Record<string, unknown>[]; meta: { changes: number } } {
    const none = { results: [], meta: { changes: 0 } };
    const one = { results: [], meta: { changes: 1 } };
    if (sql === 'INSERT INTO github_budget (hour) VALUES (?1) ON CONFLICT (hour) DO NOTHING') {
      const hour = a[0] as string;
      if (this.hours.has(hour)) return none;
      this.hours.set(hour, { requests: 0, rate_remaining: null, rate_limit: null });
      return one;
    }
    if (
      sql.startsWith('INSERT INTO github_source_budget (hour, source_id) SELECT ?1, ?2 WHERE ?2 IS NOT NULL')
    ) {
      const [hour, who] = a as [string, string | null];
      if (who === null || this.shares.has(`${hour}|${who}`)) return none;
      this.shares.set(`${hour}|${who}`, 0);
      return one;
    }
    if (sql.startsWith('UPDATE github_budget SET requests = requests + 1')) {
      const [hour, cap, now, host, who, share, file, filePool, floorPool] = a as [
        string,
        number,
        string,
        string,
        string | null,
        number,
        number,
        number,
        number,
      ];
      const row = this.hours.get(hour);
      const stopped = [host, '*'].some((k) => {
        const s = this.stops.get(k);
        return s !== undefined && s.until > now;
      });
      const mine = who === null ? 0 : (this.shares.get(`${hour}|${who}`) ?? 0);
      if (!row || row.requests + 1 > cap || stopped || (who !== null && mine + 1 > share)) return none;
      const files = row.file_requests ?? 0;
      if (file === 1 ? files + 1 > filePool : row.requests - files + 1 > floorPool) return none;
      row.requests++;
      row.file_requests = files + file;
      return one;
    }
    if (sql.startsWith('UPDATE github_source_budget SET requests = requests + 1')) {
      const [hour, who] = a as [string, string | null];
      const key = `${hour}|${who}`;
      if (who === null || !this.shares.has(key) || this.lastChanges <= 0) return none;
      this.shares.set(key, (this.shares.get(key) ?? 0) + 1);
      return one;
    }
    if (sql.startsWith('SELECT EXISTS (SELECT 1 FROM github_host_stop')) {
      const [hour, host, now, who] = a as [string, string, string, string | null];
      const stopped = [host, '*'].some((k) => {
        const s = this.stops.get(k);
        return s !== undefined && s.until > now;
      });
      const mine = who === null ? null : (this.shares.get(`${hour}|${who}`) ?? null);
      const files = this.hours.get(hour)?.file_requests ?? null;
      return { results: [{ stopped: stopped ? 1 : 0, mine, files }], meta: { changes: 0 } };
    }
    if (sql === 'DELETE FROM github_source_budget WHERE hour < ?1') {
      const before = a[0] as string;
      let n = 0;
      for (const k of [...this.shares.keys()])
        if ((k.split('|')[0] ?? '') < before) {
          this.shares.delete(k);
          n++;
        }
      return { results: [], meta: { changes: n } };
    }
    if (sql.startsWith('INSERT INTO budget (day, d1_writes) VALUES (?1, ?2)')) {
      this.metered += a[1] as number;
      return one;
    }
    if (sql.startsWith('INSERT INTO github_budget (hour, rate_remaining, rate_limit)')) {
      const [hour, remaining, limit] = a as [string, number, number];
      const row = this.hours.get(hour) ?? { requests: 0, rate_remaining: null, rate_limit: null };
      row.rate_remaining = remaining;
      row.rate_limit = limit;
      this.hours.set(hour, row);
      return one;
    }
    if (sql.startsWith('INSERT INTO github_host_stop (host, until, reason, at) VALUES (?1, ?2, ?3, ?4)')) {
      const [host, until, reason, at] = a as [string, string, string, string];
      const held = this.stops.get(host);
      if (held && !(until > held.until)) return none;
      this.stops.set(host, { until, reason, at });
      return one;
    }
    if (sql.startsWith('SELECT COALESCE(SUM(requests), 0) AS total')) {
      const rows = [...this.hours].filter(([h]) => h.slice(0, 10) === a[0]).map(([, r]) => r.requests);
      return {
        results: [{ total: rows.reduce((x, y) => x + y, 0), busiest: Math.max(0, ...rows) }],
        meta: { changes: 0 },
      };
    }
    if (sql.startsWith('SELECT rate_remaining, rate_limit FROM github_budget')) {
      const last = [...this.hours]
        .filter(([h, r]) => h.slice(0, 10) === a[0] && r.rate_limit !== null)
        .sort(([x], [y]) => (x < y ? 1 : -1))[0];
      return {
        results: last ? [{ rate_remaining: last[1].rate_remaining, rate_limit: last[1].rate_limit }] : [],
        meta: { changes: 0 },
      };
    }
    if (sql.startsWith('SELECT host, until, reason, at FROM github_host_stop WHERE until > ?1')) {
      const live = [...this.stops]
        .filter(([, r]) => r.until > (a[0] as string))
        .map(([host, r]) => ({ host, ...r }))
        .sort((x, y) => (x.until === y.until ? (x.host < y.host ? -1 : 1) : x.until < y.until ? 1 : -1));
      return { results: live, meta: { changes: 0 } };
    }
    throw new Error(`fake D1: unexpected SQL: ${sql}`);
  }
}

const fake = () => {
  const f = new FakeD1();
  return { f, db: f as unknown as D1Database };
};
const NOW = new Date('2026-12-04T10:15:00.000Z');
const MIDNIGHT = '2026-12-05T00:00:00.000Z';
const h = (o: Record<string, string> = {}) => new Headers(o);
const API = 'api.github.com';
const RAW = 'raw.githubusercontent.com';

describe('constants and hosts', () => {
  // protects=the limits the spec fixes (4,000 an hour since 17 Dec 2026, owner decision; 2 in flight; stop below
  // 20%) and the four guarded hosts;
  // fails_when=a limit drifts, or a GitHub host is missed, or a look-alike host (github.com.evil.test) is guarded;
  // no_claim=none; every host under github.com and githubusercontent.com is guarded (S2, security review).
  it('fixes the limits and recognises exactly the GitHub hosts', () => {
    expect([GITHUB_HOURLY_CAP, GITHUB_MAX_IN_FLIGHT, GITHUB_STOP_AT_REMAINING]).toEqual([4000, 2, 0.2]);
    for (const u of [
      'https://api.github.com/repos/a/b/commits/main',
      'https://github.com/a/b/archive/x.tar.gz',
      'https://raw.githubusercontent.com/a/b/c/d.json',
      'https://codeload.github.com/a/b/tar.gz/x',
      'https://API.GitHub.com/x',
      'https://github.com./a/b',
      'https://github.com../a/b',
      'https://gist.github.com/x',
      'https://objects.githubusercontent.com/x',
      'https://gist.githubusercontent.com/x',
    ])
      expect(isGithubUrl(u), u).toBe(true);
    for (const u of [
      'https://github.com.evil.test/x',
      'https://example.test/github.com',
      'not a url',
      'ftp://github.com/x',
      'https://notgithub.com/x',
      'https://githubusercontent.com.evil.test/x',
    ])
      expect(isGithubUrl(u), u).toBe(false);
    expect(utcHour(NOW)).toBe('2026-12-04T10');
  });
});

describe('reserveGithub', () => {
  // protects=AC14: the hourly cap of 4,000 holds, across every host, and a refused reservation is not counted;
  // fails_when=the 4,001st reservation in one UTC hour passes, or the next hour stays blocked;
  // no_claim=the UPDATE is atomic in real D1 under concurrency (packages/db/test/github-budget.workers.test.ts).
  it('refuses the 4,001st reservation in an hour, and opens again the next hour', async () => {
    const { f, db } = fake();
    // The file pool (sources' file reads) and the floor (everything else) together make the cap.
    for (let i = 0; i < GITHUB_FILE_POOL; i++)
      expect(await reserveGithub(db, NOW, i % 2 ? GITHUB_CONTENTS_KEY : RAW, `s${i % 4}`)).toBe(true);
    for (let i = 0; i < GITHUB_FLOOR_POOL; i++)
      expect(await reserveGithub(db, NOW, i % 2 ? API : RAW)).toBe(true);
    // One cap across every host.
    expect(await reserveGithub(db, NOW, API)).toBe(false);
    expect(await reserveGithub(db, NOW, RAW)).toBe(false);
    expect(await reserveGithub(db, NOW, RAW, 's0')).toBe(false);
    expect(f.hours.get('2026-12-04T10')?.requests).toBe(4000);
    expect(await reserveGithub(db, new Date('2026-12-04T11:00:00.000Z'), API)).toBe(true);
    expect(f.hours.get('2026-12-04T11')?.requests).toBe(1);
  });

  // protects=the 18 Dec 2026 staging starvation: OpenSSF took all 4,000 requests of hour 00. A reader is held to
  // GITHUB_SOURCE_HOURLY_SHARE an hour, refusals are not counted against it, other readers still reserve, and the
  // share resets the next hour; fails_when=one reader passes its share, a refused call is counted, or another reader
  // is refused because of it; no_claim=the real SQL (packages/db/test/github-budget.workers.test.ts).
  it('holds each reader to its hourly share, and says why a reservation was refused', async () => {
    const { f, db } = fake();
    const OSSF = 'openssf-malicious-packages';
    const FILE = GITHUB_CONTENTS_KEY;
    for (let i = 0; i < GITHUB_SOURCE_HOURLY_SHARE; i++)
      expect(await reserveGithub(db, NOW, FILE, OSSF)).toBe(true);
    expect(await reserveGithub(db, NOW, FILE, OSSF)).toBe(false);
    expect(await reserveGithub(db, NOW, API, OSSF)).toBe(false); // the share covers its head and compare calls too
    expect(f.shares.get(`2026-12-04T10|${OSSF}`)).toBe(GITHUB_SOURCE_HOURLY_SHARE);
    expect(await githubRefusal(db, NOW, FILE, OSSF)).toBe('source-share');
    // Everyone else still has the rest of the hour.
    expect(await reserveGithub(db, NOW, FILE, 'cve-list')).toBe(true);
    expect(await reserveGithub(db, NOW, API, 'fix-reach')).toBe(true);
    expect(await reserveGithub(db, NOW, API)).toBe(true);
    expect(f.hours.get('2026-12-04T10')).toMatchObject({
      requests: GITHUB_SOURCE_HOURLY_SHARE + 3,
      file_requests: GITHUB_SOURCE_HOURLY_SHARE + 1,
    });
    // Next hour: a new share.
    expect(await reserveGithub(db, new Date('2026-12-04T11:00:00.000Z'), FILE, OSSF)).toBe(true);
    // Source file reads stop at the file pool; their head and compare calls go on in the floor.
    for (let i = 0; f.hours.get('2026-12-04T10')?.file_requests !== GITHUB_FILE_POOL; i++)
      expect(await reserveGithub(db, NOW, i % 2 ? FILE : RAW, `filler-${i % 3}`)).toBe(true);
    expect(await reserveGithub(db, NOW, FILE, 'cve-list')).toBe(false);
    expect(await githubRefusal(db, NOW, FILE, 'cve-list')).toBe('file-pool');
    expect(await reserveGithub(db, NOW, API, 'cve-list')).toBe(true);
    // The floor fills only with floor requests; then the hour is at its cap.
    while (await reserveGithub(db, NOW, API));
    expect(f.hours.get('2026-12-04T10')?.requests).toBe(GITHUB_HOURLY_CAP);
    expect(await githubRefusal(db, NOW, API, 'cve-list')).toBe('hour-cap');
    await recordGithubResponse(db, 429, h({}), NOW, undefined, API);
    expect(await githubRefusal(db, NOW, API, 'cve-list')).toBe('stopped');
  });

  // The 18 Dec review of #95: nine git sources at their share could fill the hour, and fix-reach (which waits
  // while the floor is busy) and every source's head and compare call got nothing.
  it('three busy sources cannot starve fix-reach or the head and compare calls of other sources', async () => {
    const { f, db } = fake();
    const busy = ['openssf-malicious-packages', 'cve-list', 'github-advisory-database'];
    for (const src of busy) while (await reserveGithub(db, NOW, GITHUB_CONTENTS_KEY, src));
    const row = f.hours.get('2026-12-04T10');
    expect(row?.file_requests).toBe(GITHUB_FILE_POOL);
    // A fourth source's file reads wait for the next hour; its head call does not.
    expect(await reserveGithub(db, NOW, GITHUB_CONTENTS_KEY, 'poc-in-github')).toBe(false);
    expect(await githubRefusal(db, NOW, GITHUB_CONTENTS_KEY, 'poc-in-github')).toBe('file-pool');
    expect(await reserveGithub(db, NOW, API, 'poc-in-github')).toBe(true);
    // The floor holds only that head call, under fix-reach's ceiling (half the floor): its whole tick (150) fits.
    const floor = (row?.requests ?? 0) - (row?.file_requests ?? 0);
    expect(floor).toBe(1);
    expect(floor).toBeLessThan(GITHUB_FLOOR_POOL / 2);
    for (let i = 0; i < 150; i++) expect(await reserveGithub(db, NOW, API, 'fix-reach')).toBe(true);
    // fix-reach's compare calls never count as file reads, even on a contents-looking key.
    expect(await reserveGithub(db, NOW, GITHUB_CONTENTS_KEY, 'fix-reach')).toBe(true);
  });

  it('prunes source shares older than GITHUB_SOURCE_BUDGET_KEEP_DAYS and meters the deletes', async () => {
    const { f, db } = fake();
    await reserveGithub(db, new Date('2026-12-01T09:00:00.000Z'), API, 'cve-list');
    await reserveGithub(db, new Date('2026-12-01T10:30:00.000Z'), API, 'cve-list');
    await reserveGithub(db, NOW, API, 'cve-list');
    const metered = f.metered;
    expect(GITHUB_SOURCE_BUDGET_KEEP_DAYS).toBe(3);
    expect(await pruneGithubSourceBudget(db, NOW)).toBe(1); // 12-01T09 goes; 12-01T10 is exactly 3 days old
    expect([...f.shares.keys()].sort()).toEqual(['2026-12-01T10|cve-list', '2026-12-04T10|cve-list']);
    expect(f.metered - metered).toBe(1);
    expect(await pruneGithubSourceBudget(db, NOW)).toBe(0);
  });

  // protects=AC14: a rate-limit 403 stops requests to the host that answered until the next UTC midnight, across
  // every Worker sharing D1; fails_when=a reservation to that host passes during the stop, the stop ends before
  // midnight, or a refusal is counted; no_claim=http.ts does not send the refused request (github-guard.test.ts).
  it('a rate-limit 403 sets a stop until the next UTC midnight and refuses that host until then', async () => {
    const { f, db } = fake();
    expect(await reserveGithub(db, NOW, API)).toBe(true);
    const stop = await recordGithubResponse(
      db,
      403,
      h({ 'x-ratelimit-remaining': '0' }),
      NOW,
      undefined,
      API,
    );
    expect(stop).toEqual({ until: MIDNIGHT, reason: `status 403 from ${API}` });
    expect(f.stops.get(API)).toEqual({
      until: MIDNIGHT,
      reason: `status 403 from ${API}`,
      at: NOW.toISOString(),
    });
    expect(await reserveGithub(db, NOW, API)).toBe(false);
    expect(await reserveGithub(db, new Date('2026-12-04T23:59:59.999Z'), API)).toBe(false);
    expect(f.hours.get('2026-12-04T10')?.requests).toBe(1);
    expect(await reserveGithub(db, new Date(MIDNIGHT), API)).toBe(true);
  });

  // protects=task fca62bc6 (403 kinds): only a 403 that is a rate limit stops the host: X-RateLimit-Remaining 0, a
  // Retry-After, or a body naming a rate limit (secondary or primary); a 403 about one repo (blocked, DMCA,
  // private, SSO) stops nothing and is not refused afterwards; 429 is unchanged;
  // fails_when=a permission 403 stops api.github.com for every source, or a rate-limit 403 of any kind does not;
  // no_claim=every wording GitHub uses is recognised (an unreadable remaining header counts as a rate limit).
  it('stops the host on a rate-limit 403 of each kind, and never on a 403 about one repo', async () => {
    const SECONDARY = '{"message":"You have exceeded a secondary rate limit. Please wait a few minutes."}';
    const PRIMARY = '{"message":"API rate limit exceeded for user ID 1."}';
    const rateLimit: [string, Headers, string | undefined][] = [
      ['remaining 0', h({ 'x-ratelimit-remaining': '0', 'x-ratelimit-limit': '5000' }), undefined],
      ['remaining 0 alone', h({ 'x-ratelimit-remaining': '0' }), '{"message":"Forbidden"}'],
      ['remaining unreadable', h({ 'x-ratelimit-remaining': 'n/a' }), undefined],
      ['Retry-After', h({ 'retry-after': '30' }), undefined],
      ['Retry-After as a date', h({ 'retry-after': 'Fri, 04 Dec 2026 10:16:00 GMT' }), undefined],
      ['secondary limit body', h({ 'x-ratelimit-remaining': '4000' }), SECONDARY],
      ['abuse detection body', h(), '{"message":"You have triggered an abuse detection mechanism."}'],
      ['primary limit body', h(), PRIMARY],
      ['hyphenated', h(), '{"message":"rate-limit hit"}'],
      [
        'login lockout',
        h(),
        '{"message":"Maximum number of login attempts exceeded. Please try again later."}',
      ],
    ];
    for (const [kind, headers, body] of rateLimit) {
      expect(isRateLimit403(headers, body), kind).toBe(true);
      const { db } = fake();
      expect((await recordGithubResponse(db, 403, headers, NOW, body, API))?.until, kind).toBe(MIDNIGHT);
      expect(await reserveGithub(db, NOW, API), kind).toBe(false);
    }
    const aboutTheRepo: [string, Headers, string | undefined][] = [
      [
        'blocked repo',
        h({ 'x-ratelimit-remaining': '4999', 'x-ratelimit-limit': '5000' }),
        '{"message":"Repository access blocked","block":{"reason":"tos"}}',
      ],
      [
        'DMCA',
        h({ 'x-ratelimit-remaining': '4999' }),
        '{"message":"Repository access blocked","block":{"reason":"dmca"}}',
      ],
      [
        'private repo, token without access',
        h({ 'x-ratelimit-remaining': '4999' }),
        '{"message":"Resource not accessible by personal access token"}',
      ],
      [
        'SSO',
        h({ 'x-github-sso': 'required; url=https://github.com/orgs/acme/sso' }),
        '{"message":"Resource protected by organization SAML enforcement."}',
      ],
      ['no body, no headers', h(), undefined],
    ];
    for (const [kind, headers, body] of aboutTheRepo) {
      expect(isRateLimit403(headers, body), kind).toBe(false);
      expect(githubStopFor(403, headers, NOW, body, API), kind).toBeNull();
      const { f, db } = fake();
      expect(await reserveGithub(db, NOW, API), kind).toBe(true);
      expect(await recordGithubResponse(db, 403, headers, NOW, body, API), kind).toBeNull();
      expect(f.stops.size, kind).toBe(0);
      expect(await reserveGithub(db, NOW, API), kind).toBe(true);
    }
    // A 403 about one repo still counts toward the token's low-remaining stop for every host, as any response does.
    expect(
      githubStopFor(403, h({ 'x-ratelimit-remaining': '10', 'x-ratelimit-limit': '5000' }), NOW, '{}', API),
    ).not.toBeNull();
    // 429 is unchanged: any 429 stops the host for the day.
    expect(githubStopFor(429, h(), NOW)).toEqual({ until: MIDNIGHT, reason: 'status 429' });
  });

  // protects=the owner's rule of 17 Dec 2026: a stop is per host. One 429 from raw.githubusercontent.com (per-IP
  // limits on shared egress) must not stop api.github.com, whose token budget is separate;
  // fails_when=a raw 429 refuses an api.github.com reservation, or the raw stop is not kept;
  // no_claim=GitHub's limits for the two hosts are in fact independent (GitHub documents them separately).
  it('a 429 from raw.githubusercontent.com stops raw only; api.github.com keeps reserving', async () => {
    const { f, db } = fake();
    expect(await recordGithubResponse(db, 429, h(), NOW, undefined, RAW)).toEqual({
      until: MIDNIGHT,
      reason: `status 429 from ${RAW}`,
    });
    expect(await reserveGithub(db, NOW, RAW)).toBe(false);
    expect(await reserveGithub(db, NOW, API)).toBe(true);
    expect(await reserveGithub(db, NOW, 'codeload.github.com')).toBe(true);
    expect([...f.stops.keys()]).toEqual([RAW]);
  });

  // protects=the guard reaches the same decisions through the object the collector passes to http.ts;
  // fails_when=githubGuardFor drops the stop or reserves on another table;
  // no_claim=the collector actually passes it (apps/collector/src/step.ts, Workers tests).
  it('githubGuardFor wraps reserve and record', async () => {
    const { f, db } = fake();
    const guard = githubGuardFor(db);
    expect(await guard.reserve(NOW, RAW)).toBe(true);
    await guard.record(429, h(), NOW, undefined, RAW);
    expect(f.stops.get(RAW)?.reason).toBe(`status 429 from ${RAW}`);
    expect(await guard.reserve(NOW, RAW)).toBe(false);
    expect(await guard.reserve(NOW, API)).toBe(true);
  });
});

describe('write meter (R4, review)', () => {
  // protects=REVIEW.md "D1 writes go through the budget meter": the guard's own ti_control writes are counted;
  // fails_when=a reservation or a recorded response writes ti_control without adding to `budget`;
  // no_claim=the real SQL (packages/db/test/github-budget.workers.test.ts runs it in D1).
  it('counts 2 units per reservation and 1 per recorded row', async () => {
    const { f, db } = fake();
    await reserveGithub(db, NOW, API);
    expect(f.metered).toBe(2);
    await recordGithubResponse(
      db,
      200,
      h({ 'x-ratelimit-remaining': '4000', 'x-ratelimit-limit': '5000' }),
      NOW,
      undefined,
      API,
    );
    expect(f.metered).toBe(3);
    await recordGithubResponse(db, 200, h(), NOW, undefined, API);
    expect(f.metered).toBe(3);
  });
});

describe('recordGithubResponse', () => {
  // protects=AC14: X-RateLimit-Remaining 900 of 5000 (18%) stops every GitHub host until X-RateLimit-Reset (the
  // token's budget is shared by api and raw), and the headers are kept;
  // fails_when=a low remaining count sets no stop, stops only the answering host, ignores the reset time, or
  // 20.02% stops;
  // no_claim=GitHub's headers are accurate.
  it('stops until X-RateLimit-Reset when remaining is below 20% of the limit', async () => {
    const { f, db } = fake();
    const reset = Math.floor(Date.parse('2026-12-04T10:47:00.000Z') / 1000);
    const headers = h({
      'x-ratelimit-remaining': '900',
      'x-ratelimit-limit': '5000',
      'x-ratelimit-reset': String(reset),
    });
    expect(await recordGithubResponse(db, 200, headers, NOW, undefined, API)).toEqual({
      until: '2026-12-04T10:47:00.000Z',
      reason: `rate limit remaining 900 of 5000 from ${API}`,
    });
    expect(f.hours.get('2026-12-04T10')).toMatchObject({ rate_remaining: 900, rate_limit: 5000 });
    expect(await reserveGithub(db, NOW, API)).toBe(false);
    expect(await reserveGithub(db, NOW, RAW)).toBe(false);
    expect([...f.stops.keys()]).toEqual(['*']);
    expect(f.stops.get('*')?.reason).toBe(
      `rate limit remaining 900 of 5000 from ${API} (every GitHub host: they share the token)`,
    );
    expect(await reserveGithub(db, new Date('2026-12-04T10:47:00.000Z'), API)).toBe(true);
    expect(await reserveGithub(db, new Date('2026-12-04T10:47:00.000Z'), RAW)).toBe(true);

    const ok = fake();
    const fine = h({
      'x-ratelimit-remaining': '1001',
      'x-ratelimit-limit': '5000',
      'x-ratelimit-reset': String(reset),
    });
    expect(await recordGithubResponse(ok.db, 200, fine, NOW, undefined, API)).toBeNull();
    expect(ok.f.stops.size).toBe(0);
    expect(ok.f.hours.get('2026-12-04T10')).toMatchObject({ rate_remaining: 1001, rate_limit: 5000 });
  });

  // protects=a Retry-After later than midnight wins; an earlier one does not shorten the day stop; a body
  // naming a secondary rate limit stops like a 403;
  // fails_when=Retry-After is ignored, or shortens a stop, or a secondary-limit message sets no stop;
  // no_claim=every wording GitHub uses for a secondary limit is recognised.
  it('Retry-After larger than the day stop wins, and a secondary-limit body stops for the day', async () => {
    const late = new Date('2026-12-04T23:50:00.000Z');
    expect(githubStopFor(429, h({ 'retry-after': '3600' }), late)).toEqual({
      until: '2026-12-05T00:50:00.000Z',
      reason: 'retry-after (status 429)',
    });
    expect(githubStopFor(403, h({ 'retry-after': '60' }), NOW)).toEqual({
      until: MIDNIGHT,
      reason: 'status 403',
    });
    expect(githubStopFor(422, h(), NOW, '{"message":"You have exceeded a secondary rate limit."}')).toEqual({
      until: MIDNIGHT,
      reason: 'secondary rate limit',
    });
    expect(githubStopFor(200, h(), NOW)).toBeNull();
    expect(githubStopFor(304, h({ etag: '"x"' }), NOW)).toBeNull();
    // A broken header cannot stop GitHub for more than seven days.
    expect(githubStopFor(429, h({ 'retry-after': '99999999999999999999' }), NOW)?.until).toBe(
      '2026-12-11T10:15:00.000Z',
    );
  });

  // protects=a stop is only ever extended: a later, shorter stop never cuts an active day stop short;
  // fails_when=a low-remaining stop until 10:47 replaces a 403 stop until midnight;
  // no_claim=two Workers racing on the row (the real upsert's WHERE does this in D1).
  it('never shortens an active stop', async () => {
    const { f, db } = fake();
    await recordGithubResponse(db, 403, h({ 'x-ratelimit-remaining': '0' }), NOW, undefined, API);
    const reset = Math.floor(Date.parse('2026-12-04T10:47:00.000Z') / 1000);
    await recordGithubResponse(
      db,
      200,
      h({ 'x-ratelimit-remaining': '1', 'x-ratelimit-limit': '5000', 'x-ratelimit-reset': String(reset) }),
      new Date('2026-12-04T10:20:00.000Z'),
      undefined,
      API,
    );
    // The low remaining count is a stop for every host ('*'), and a shorter stop on the same host does not
    // replace the day stop either.
    await recordGithubResponse(
      db,
      429,
      h({ 'retry-after': '60' }),
      new Date('2026-12-04T10:21:00.000Z'),
      undefined,
      API,
    );
    expect(f.stops.get(API)).toEqual({
      until: MIDNIGHT,
      reason: `status 403 from ${API}`,
      at: NOW.toISOString(),
    });
    expect(f.stops.get('*')?.until).toBe('2026-12-04T10:47:00.000Z');
  });
});

describe('githubUsage', () => {
  // protects=/ops and the watchdog see today's GitHub request count, the busiest hour, the last rate headers and
  // an active stop; fails_when=yesterday is counted, or an expired stop is shown as active;
  // no_claim=the /ops page renders these fields (the API returns them; ti-web does not show them yet).
  it("reports today's requests and the active stop only", async () => {
    const { f, db } = fake();
    f.hours.set('2026-12-03T22', { requests: 999, rate_remaining: 10, rate_limit: 5000 });
    f.hours.set('2026-12-04T08', { requests: 40, rate_remaining: 4000, rate_limit: 5000 });
    f.hours.set('2026-12-04T09', { requests: 7, rate_remaining: null, rate_limit: null });
    f.hours.set('2026-12-04T10', { requests: 3, rate_remaining: null, rate_limit: null });
    expect(await githubUsage(db, NOW)).toEqual({
      day: '2026-12-04',
      requestsToday: 50,
      busiestHour: 40,
      hourlyCap: 4000,
      rateRemaining: 4000,
      rateLimit: 5000,
      stop: null,
      stops: [],
    });
    const rawStop = { until: MIDNIGHT, reason: `status 429 from ${RAW}`, at: NOW.toISOString() };
    const apiStop = {
      until: '2026-12-04T10:47:00.000Z',
      reason: `rate limit remaining 1 of 5000 from ${API}`,
      at: NOW.toISOString(),
    };
    f.stops.set(RAW, rawStop);
    f.stops.set(API, apiStop);
    const u = await githubUsage(db, NOW);
    expect(u.stop).toEqual({ ...rawStop, host: RAW });
    expect(u.stops).toEqual([
      { ...rawStop, host: RAW },
      { ...apiStop, host: API },
    ]);
    expect((await githubUsage(db, new Date('2026-12-04T11:00:00.000Z'))).stops).toEqual([
      { ...rawStop, host: RAW },
    ]);
    expect((await githubUsage(db, new Date(MIDNIGHT))).stop).toBeNull();
  });
});

describe('githubStopFor host', () => {
  it('names the host that answered in the stop reason (staging stopped on an unnamed 429, 17 Dec 2026)', () => {
    const now = new Date('2026-12-17T00:00:26Z');
    expect(githubStopFor(429, new Headers(), now, undefined, 'raw.githubusercontent.com')).toEqual({
      until: '2026-12-18T00:00:00.000Z',
      reason: 'status 429 from raw.githubusercontent.com',
    });
    expect(githubStopFor(429, new Headers(), now)?.reason).toBe('status 429');
    expect(githubStopFor(429, new Headers(), now, undefined, 'bad host\n')?.reason).toBe('status 429');
  });
});

describe('githubHostOf', () => {
  // protects=stops are kept under one name per host; fails_when=case or a trailing dot makes a second key, or
  // a non-GitHub URL gets a host; no_claim=none.
  it('normalises GitHub hosts and rejects everything else', () => {
    expect(githubHostOf('https://RAW.githubusercontent.com./a/b')).toBe(RAW);
    expect(githubHostOf('https://api.github.com/repos/x/y')).toBe(API);
    expect(githubHostOf('https://github.com.evil.test/')).toBeNull();
    expect(githubHostOf('not a url')).toBeNull();
  });

  // protects=file reads through the contents API keep their own stop key (review of #93); fails_when=a contents read
  // is keyed as api.github.com, or compare/head or another host is keyed as contents; no_claim=none.
  it('githubStopKeyOf keys contents reads apart from the rest of api.github.com', () => {
    expect(githubStopKeyOf('https://api.github.com/repos/o/r/contents/a/b.json?ref=x')).toBe(
      GITHUB_CONTENTS_KEY,
    );
    expect(githubStopKeyOf('https://API.github.com./repos/o/r/contents/x')).toBe(GITHUB_CONTENTS_KEY);
    expect(githubStopKeyOf('https://api.github.com/repos/o/r/compare/a...b')).toBe(API);
    expect(githubStopKeyOf('https://api.github.com/repos/o/r/commits/main')).toBe(API);
    expect(githubStopKeyOf('https://raw.githubusercontent.com/o/r/main/contents/x')).toBe(RAW);
    expect(githubStopKeyOf('https://example.test/repos/o/r/contents/x')).toBeNull();
  });

  // protects=the stop reason names the host that answered; fails_when=a reason omits the host, or a host that is
  // not a plain name reaches the stored reason; no_claim=none.
  it('githubStopFor names a plain host in the reason, and only a plain host', () => {
    expect(githubStopFor(429, h(), NOW, undefined, RAW)?.reason).toBe(`status 429 from ${RAW}`);
    expect(githubStopFor(429, h(), NOW, undefined, 'bad host\n')?.reason).toBe('status 429');
  });
});
