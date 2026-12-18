import {
  GITHUB_CONTENTS_KEY,
  GITHUB_HOURLY_CAP,
  type GithubGuard,
  githubStopFor,
} from '@ti/core/github-budget';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { PatternError } from '../src/errors';
import { rawToContentsUrl, request, resetGithubProcessState } from '../src/http';
import { sourceWith } from './examples';
import { makeCtx, NOW, reply, route } from './helpers';

const source = sourceWith('cisa-advisories');
const API = 'https://api.github.com/repos/github/advisory-database/commits/main';
const RAW = 'https://raw.githubusercontent.com/github/advisory-database/abc/x.json';
const OTHER = 'https://example.test/data';
const MIDNIGHT = '2025-05-22T00:00:00.000Z';

beforeEach(resetGithubProcessState);
afterEach(resetGithubProcessState);

/**
 * An in-memory stand-in for the ti_control guard (github-budget.ts over D1): same cap, same stop rule. It
 * counts calls so a test can see whether a request was reserved.
 */
function memoryGuard(opts: { refuse?: boolean; throws?: boolean } = {}) {
  const state = {
    reserved: 0,
    refused: 0,
    recorded: [] as number[],
    hosts: [] as string[],
    stops: new Map<string, string>(),
  };
  const guard: GithubGuard = {
    async reserve(now, host) {
      if (opts.throws) throw new Error('D1 down');
      const stopped = (state.stops.get(host) ?? '') > now.toISOString();
      if (opts.refuse || state.reserved >= GITHUB_HOURLY_CAP || stopped) {
        state.refused++;
        return false;
      }
      state.reserved++;
      return true;
    },
    async record(status, headers, now, body, host) {
      state.recorded.push(status);
      state.hosts.push(host);
      const stop = githubStopFor(status, headers, now, body, host);
      if (stop && stop.until > (state.stops.get(host) ?? '')) state.stops.set(host, stop.until);
    },
  };
  return { guard, state };
}

async function failure(p: Promise<unknown>): Promise<PatternError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(PatternError);
    return e as PatternError;
  }
  throw new Error('expected a PatternError');
}

describe('GitHub hosts in request()', () => {
  // protects=AC14 and the owner's per-host rule (17 Dec 2026): a GitHub rate-limit 403 fails the step with github-budget
  // (no wait, no retry) and the next request to that host is not sent, in this process and, through the shared
  // guard, in a fresh one; another GitHub host is still sent;
  // fails_when=the 403 is retried or waited on, a later request to the same host reaches fetch before midnight,
  // or the stop also blocks raw.githubusercontent.com;
  // no_claim=the stop survives in D1 (packages/core/src/github-budget.test.ts and the Workers test cover that).
  it('a rate-limit 403 stops that GitHub host until the next UTC midnight; other GitHub hosts are still sent', async () => {
    const { guard, state } = memoryGuard();
    const h = makeCtx({ source, routes: [route(API, reply('', 403, { 'retry-after': '1' }))] });
    h.ctx.githubGuard = guard;
    const err = await failure(request(h.ctx, API));
    expect(err).toMatchObject({ code: 'github-budget', retryable: false, status: 403 });
    expect(err.message).toContain(MIDNIGHT);
    expect(h.requests).toHaveLength(1);
    expect(h.waits).toEqual([]);
    expect(err.message).toContain('api.github.com');
    expect(state.recorded).toEqual([403]);
    expect(state.hosts).toEqual(['api.github.com']);

    // Same process, other source, no guard: the same host is refused before fetch.
    const next = makeCtx({ source, routes: [route(API, reply('{}'))] });
    expect((await failure(request(next.ctx, API))).code).toBe('github-budget');
    expect(next.requests).toHaveLength(0);

    // A fresh process (no local stop) with the shared guard: still refused, still not sent.
    resetGithubProcessState();
    const fresh = makeCtx({ source, routes: [route(API, reply('{}'))] });
    fresh.ctx.githubGuard = guard;
    expect((await failure(request(fresh.ctx, API))).code).toBe('github-budget');
    expect(fresh.requests).toHaveLength(0);
    expect(state.refused).toBe(1);

    // raw.githubusercontent.com is another host: sent, with and without the shared guard.
    const raw = makeCtx({ source, routes: [route(RAW, reply('{}'))] });
    raw.ctx.githubGuard = guard;
    expect((await request(raw.ctx, RAW)).text).toBe('{}');
    expect(raw.requests).toHaveLength(1);

    // Non-GitHub hosts are not affected by the GitHub stop.
    const other = makeCtx({ source, routes: [route(OTHER, reply('ok'))] });
    expect((await request(other.ctx, OTHER)).text).toBe('ok');
  });

  // protects=task fca62bc6 (403 kinds): a 403 that is not a rate limit (blocked, DMCA, private, SSO) fails only that
  // request, as code `http`, and stops nothing, in this process or the shared guard; each kind of rate-limit 403
  // (remaining 0, Retry-After, a body naming a rate limit) still fails with github-budget and stops the host;
  // fails_when=a permission 403 stops api.github.com, or a rate-limit 403 of any kind is let through;
  // no_claim=what callers do with an `http` 403 (fix-reach tests cover the reachability job).
  it('a 403 about one repo fails that request alone; every kind of rate-limit 403 stops the host', async () => {
    const aboutTheRepo: [string, Record<string, string>, string][] = [
      ['blocked', { 'x-ratelimit-remaining': '4999' }, '{"message":"Repository access blocked"}'],
      [
        'DMCA',
        { 'x-ratelimit-remaining': '4998' },
        '{"message":"Repository access blocked","block":{"reason":"dmca"}}',
      ],
      ['private', {}, '{"message":"Resource not accessible by personal access token"}'],
      ['SSO', {}, '{"message":"Resource protected by organization SAML enforcement."}'],
    ];
    for (const [kind, headers, body] of aboutTheRepo) {
      resetGithubProcessState();
      const { guard, state } = memoryGuard();
      const h = makeCtx({ source, routes: [route(API, reply(body, 403, headers))] });
      h.ctx.githubGuard = guard;
      const err = await failure(request(h.ctx, API));
      expect(err, kind).toMatchObject({ code: 'http', status: 403 });
      expect(state.recorded, kind).toEqual([403]);
      expect(state.stops.size, kind).toBe(0);
      // The next request to the same host is sent, with and without the shared guard.
      const next = makeCtx({ source, routes: [route(API, reply('{}'))] });
      next.ctx.githubGuard = guard;
      expect((await request(next.ctx, API)).text, kind).toBe('{}');
      const bare = makeCtx({ source, routes: [route(API, reply('{}'))] });
      expect((await request(bare.ctx, API)).text, kind).toBe('{}');
    }
    const rateLimit: [string, Record<string, string>, string][] = [
      ['remaining 0', { 'x-ratelimit-remaining': '0' }, '{"message":"Forbidden"}'],
      ['Retry-After', { 'retry-after': '120' }, '{}'],
      ['secondary limit', {}, '{"message":"You have exceeded a secondary rate limit."}'],
      ['primary limit', {}, '{"message":"API rate limit exceeded for user ID 1."}'],
    ];
    for (const [kind, headers, body] of rateLimit) {
      resetGithubProcessState();
      const { guard, state } = memoryGuard();
      const h = makeCtx({ source, routes: [route(API, reply(body, 403, headers))] });
      h.ctx.githubGuard = guard;
      const err = await failure(request(h.ctx, API));
      expect(err, kind).toMatchObject({ code: 'github-budget', status: 403 });
      expect(state.stops.get('api.github.com'), kind).toBe(MIDNIGHT);
      const next = makeCtx({ source, routes: [route(API, reply('{}'))] });
      expect((await failure(request(next.ctx, API))).code, kind).toBe('github-budget');
      expect(next.requests, kind).toHaveLength(0);
    }
  });

  // protects=AC14: a refused reservation (the 1,001st in an hour, or a stop) means the request is never sent;
  // a failing guard fails closed;
  // fails_when=fetch is called after the guard said no or threw;
  // no_claim=the cap is counted correctly in D1 (core test).
  it('does not send a request the guard refuses, or when the guard fails', async () => {
    const capped = memoryGuard();
    const h = makeCtx({ source, routes: [route(RAW, reply('{}'))] });
    h.ctx.githubGuard = capped.guard;
    capped.state.reserved = GITHUB_HOURLY_CAP;
    const err = await failure(request(h.ctx, RAW));
    expect(err).toMatchObject({ code: 'github-budget', retryable: false });
    expect(h.requests).toHaveLength(0);

    const broken = makeCtx({ source, routes: [route(RAW, reply('{}'))] });
    broken.ctx.githubGuard = memoryGuard({ throws: true }).guard;
    expect((await failure(request(broken.ctx, RAW))).code).toBe('github-budget');
    expect(broken.requests).toHaveLength(0);
  });

  // protects=AC14: X-RateLimit-Remaining 900 of 5000 stops every GitHub host until X-RateLimit-Reset (the token's
  // budget is shared by api and raw), while the response that carried it is still returned;
  // fails_when=the next request to any GitHub host is sent before the reset, or stays blocked after it;
  // no_claim=GitHub's reset time is right.
  it('stops after X-RateLimit-Remaining 900 of 5000 until the reset', async () => {
    const reset = Math.floor(NOW.getTime() / 1000) + 600;
    const h = makeCtx({
      source,
      routes: [
        route(
          API,
          reply('a'.repeat(40), 200, {
            'x-ratelimit-remaining': '900',
            'x-ratelimit-limit': '5000',
            'x-ratelimit-reset': String(reset),
          }),
        ),
      ],
    });
    expect((await request(h.ctx, API)).text).toBe('a'.repeat(40));
    expect((await failure(request(h.ctx, API))).code).toBe('github-budget');
    expect(h.requests).toHaveLength(1);
    const raw = makeCtx({ source, routes: [route(RAW, reply('{}'))] });
    expect((await failure(request(raw.ctx, RAW))).code).toBe('github-budget');
    expect(raw.requests).toHaveLength(0);
    const later = makeCtx({
      source,
      now: new Date(reset * 1000),
      routes: [route(API, reply('b')), route(RAW, reply('{}'))],
    });
    expect((await request(later.ctx, API)).text).toBe('b');
    expect((await request(later.ctx, RAW)).text).toBe('{}');
  });

  // protects=AC14: at most 2 GitHub requests in flight per process; a third waits and is sent once one ends;
  // fails_when=three GitHub requests are in flight at once, or the third never goes;
  // no_claim=a limit across Workers (each isolate keeps its own 2; the hourly cap is the shared limit).
  it('a third concurrent GitHub request waits for a free slot', async () => {
    const pending: Array<() => void> = [];
    const respond = () =>
      new Promise<Response>((resolve) => {
        pending.push(() => resolve(new Response('{}')));
      });
    const hs = [0, 1, 2].map(() => makeCtx({ source, routes: [route(RAW, respond)] }));
    const all = hs.map((x) => request(x.ctx, RAW));
    const sent = () => hs.reduce((n, x) => n + x.requests.length, 0);
    await new Promise((r) => setTimeout(r, 20));
    expect(sent()).toBe(2);
    pending.shift()?.();
    await new Promise((r) => setTimeout(r, 20));
    expect(sent()).toBe(3);
    for (const p of pending.splice(0)) p();
    await Promise.all(all);
  });

  // protects=AC14: a 304 answer to the stored ETag costs one reservation and is not retried;
  // fails_when=the ETag is not sent, the 304 is reserved twice, or a second request goes out;
  // no_claim=GitHub counts 304s against the rate limit the same way.
  it('a 304 to the ETag is counted once and not retried', async () => {
    const { guard, state } = memoryGuard();
    const h = makeCtx({ source, routes: [route(API, reply(null, 304, { etag: '"abc"' }))] });
    h.ctx.githubGuard = guard;
    const r = await request(h.ctx, API, { validator: '"abc"' });
    expect(r).toMatchObject({ notModified: true, validator: '"abc"' });
    expect(h.requests).toHaveLength(1);
    expect(h.requests[0]?.headers['if-none-match']).toBe('"abc"');
    expect(state).toMatchObject({ reserved: 1, recorded: [304] });
  });

  // protects=non-GitHub hosts keep today's wait-and-retry on 429, and GitHub hosts never get it;
  // fails_when=example.test stops retrying, or api.github.com is waited on and sent twice;
  // no_claim=every other non-GitHub behaviour is unchanged (http.test.ts, run unchanged, covers the rest).
  it('retries a 429 on a non-GitHub host as before, but never on a GitHub host', async () => {
    let n = 0;
    const other = makeCtx({
      source,
      routes: [
        route(OTHER, () =>
          n++ === 0
            ? new Response('', { status: 429, headers: { 'retry-after': '2' } })
            : new Response('fine'),
        ),
      ],
    });
    const { guard, state } = memoryGuard();
    other.ctx.githubGuard = guard;
    expect((await request(other.ctx, OTHER)).text).toBe('fine');
    expect(other.waits).toEqual([2000]);
    expect(other.requests).toHaveLength(2);
    expect(state.reserved).toBe(0);

    let m = 0;
    const gh = makeCtx({
      source,
      routes: [
        route(API, () =>
          m++ === 0
            ? new Response('', { status: 429, headers: { 'retry-after': '2' } })
            : new Response('fine'),
        ),
      ],
    });
    const err = await failure(request(gh.ctx, API));
    expect(err).toMatchObject({ code: 'github-budget', status: 429 });
    expect(gh.waits).toEqual([]);
    expect(gh.requests).toHaveLength(1);
  });

  // protects=pacing is not a failure (18 Dec 2026, OpenSSF at the hourly cap): a refusal the guard explains as the
  // hour's cap or this source's share fails as `github-deferred` (the collector ends the run and keeps the cursor);
  // a refusal for a stop, or one the guard cannot explain, stays `github-budget`; nothing is sent either way;
  // fails_when=a pacing refusal reads as a stop or a stop as pacing, or a refused request reaches fetch;
  // no_claim=how the collector ends the run (apps/collector/test/step.workers.test.ts).
  it('a refusal for the hourly cap, the source share or the file pool is github-deferred; a stop is github-budget', async () => {
    for (const [why, code] of [
      ['source-share', 'github-deferred'],
      ['file-pool', 'github-deferred'],
      ['hour-cap', 'github-deferred'],
      ['stopped', 'github-budget'],
      [undefined, 'github-budget'],
    ] as const) {
      resetGithubProcessState();
      const h = makeCtx({ source, routes: [route(API, reply('{}'))] });
      h.ctx.githubGuard = {
        reserve: async () => false,
        record: async () => {},
        ...(why ? { refusal: async () => why } : {}),
      };
      const err = await failure(request(h.ctx, API));
      expect(err.code, String(why)).toBe(code);
      expect(err.retryable, String(why)).toBe(false);
      expect(h.requests, String(why)).toHaveLength(0);
    }
  });

  // protects=AC16: a redirect from any host to a GitHub host is reserved like a direct request;
  // fails_when=a redirect reaches raw.githubusercontent.com without a reservation;
  // no_claim=requests made outside http.ts (none in patterns; checked by source-rules.test.ts).
  it('reserves a redirect hop to a GitHub host', async () => {
    const { guard, state } = memoryGuard();
    const h = makeCtx({
      source,
      routes: [route(OTHER, reply(null, 302, { location: RAW })), route(RAW, reply('{"ok":1}'))],
    });
    h.ctx.githubGuard = guard;
    expect((await request(h.ctx, OTHER)).text).toBe('{"ok":1}');
    expect(h.requests.map((r) => r.url)).toEqual([OTHER, RAW]);
    expect(state.reserved).toBe(1);
  });

  // protects=the owner's per-host rule, on the 17 Dec 2026 staging case: a 429 from raw.githubusercontent.com
  // fails that step, and api.github.com requests (cve-list's compare, GHSA's commits) still go out, through the
  // shared guard in a fresh process too; fails_when=a raw 429 stops api.github.com anywhere;
  // no_claim=GitHub's limits for the two hosts are in fact independent.
  it('a 429 from raw.githubusercontent.com does not stop api.github.com', async () => {
    const { guard, state } = memoryGuard();
    const h = makeCtx({ source, routes: [route(RAW, reply('', 429))] });
    h.ctx.githubGuard = guard;
    const err = await failure(request(h.ctx, RAW));
    expect(err).toMatchObject({ code: 'github-budget', status: 429 });
    expect(err.message).toContain('raw.githubusercontent.com');

    const api = makeCtx({ source, routes: [route(API, reply('sha'))] });
    api.ctx.githubGuard = guard;
    expect((await request(api.ctx, API)).text).toBe('sha');
    resetGithubProcessState();
    const fresh = makeCtx({ source, routes: [route(API, reply('sha')), route(RAW, reply('{}'))] });
    fresh.ctx.githubGuard = guard;
    expect((await request(fresh.ctx, API)).text).toBe('sha');
    expect((await failure(request(fresh.ctx, RAW))).code).toBe('github-budget');
    expect(fresh.requests.map((q) => new URL(q.url).host)).toEqual(['api.github.com']);
    expect(state.stops.has('api.github.com')).toBe(false);
  });
});

describe('raw GitHub files through the contents API', () => {
  const CONTENTS = 'https://api.github.com/repos/github/advisory-database/contents/x.json?ref=abc';
  const MOVED = 'https://api.github.com/repos/github/advisory-database/contents/moved.json?ref=abc';
  const RAW_REDIRECT = 'https://raw.githubusercontent.com/github/advisory-database/abc/moved.json';

  // protects=the 18 Dec 2026 fix for the raw.githubusercontent.com 429: with a token, a raw file URL is read from
  // api.github.com/repos/…/contents/…?ref=… with the raw media type and the token, so it counts against the token's
  // own hourly budget (read and stopped on by the guard) instead of the shared egress IP's raw limit;
  // fails_when=a raw file request still reaches raw.githubusercontent.com while a token is held, goes out without
  // the token or the raw media type, or the token follows a redirect to another origin;
  // no_claim=GitHub's limits themselves (measured in docs/evidence/raw-github-429-2026-12-18.md).
  it('sends a raw file request to the contents API with the token, and drops it on a cross-origin redirect', async () => {
    const { guard, state } = memoryGuard();
    const h = makeCtx({
      source,
      credentials: { github: 'ghp_SECRET' },
      routes: [
        route(CONTENTS, reply('{"id":1}')),
        route(MOVED, reply('', 302, { location: OTHER })),
        route(OTHER, reply('ok')),
      ],
    });
    h.ctx.githubGuard = guard;
    expect((await request(h.ctx, RAW)).text).toBe('{"id":1}');
    expect((await request(h.ctx, RAW_REDIRECT)).text).toBe('ok');
    expect(h.requests.map((q) => [q.url, q.headers.authorization, q.headers.accept])).toEqual([
      [CONTENTS, 'Bearer ghp_SECRET', 'application/vnd.github.raw'],
      [MOVED, 'Bearer ghp_SECRET', 'application/vnd.github.raw'],
      [OTHER, undefined, 'application/vnd.github.raw'],
    ]);
    expect(state.hosts).toEqual([GITHUB_CONTENTS_KEY, GITHUB_CONTENTS_KEY]);
    expect(JSON.stringify(h.logs)).not.toContain('ghp_SECRET');
  });

  // protects=a low X-RateLimit-Remaining on a contents read stops GitHub as any api.github.com answer does, so raw
  // reads are budgeted now; fails_when=the contents API's rate-limit headers are ignored;
  // no_claim=the threshold value (github-budget.test.ts).
  it("a contents read with the token's budget nearly spent fails with github-budget", async () => {
    const { guard } = memoryGuard();
    const h = makeCtx({
      source,
      credentials: { github: 'ghp_SECRET' },
      routes: [
        route(CONTENTS, reply('', 403, { 'x-ratelimit-remaining': '0', 'x-ratelimit-limit': '5000' })),
      ],
    });
    h.ctx.githubGuard = guard;
    expect((await failure(request(h.ctx, RAW))).code).toBe('github-budget');
  });

  // protects=review of #93: file reads and compare/head share api.github.com, but a 429 or secondary limit on a file
  // read stops file reads only (GITHUB_CONTENTS_KEY), in this process and through the shared guard; compare and the
  // head SHA still go out; fails_when=a file-read limit stops api.github.com, or the next file read is still sent;
  // no_claim=a low remaining budget, which still stops every key (it is the same token).
  it('a secondary limit on a file read stops file reads, not compare or head', async () => {
    const { guard, state } = memoryGuard();
    const limited = '{"message":"You have exceeded a secondary rate limit."}';
    const h = makeCtx({
      source,
      credentials: { github: 'ghp_SECRET' },
      routes: [route(CONTENTS, reply(limited, 403))],
    });
    h.ctx.githubGuard = guard;
    const err = await failure(request(h.ctx, RAW));
    expect(err.code).toBe('github-budget');
    expect([...state.stops.keys()]).toEqual([GITHUB_CONTENTS_KEY]);

    // Same process and a fresh one with the shared guard: compare/head go out, the next file read does not.
    for (const fresh of [false, true]) {
      if (fresh) resetGithubProcessState();
      const next = makeCtx({
        source,
        credentials: { github: 'ghp_SECRET' },
        routes: [route(API, reply('sha')), route(CONTENTS, reply('{}'))],
      });
      next.ctx.githubGuard = guard;
      expect((await request(next.ctx, API)).text).toBe('sha');
      expect((await failure(request(next.ctx, RAW))).code).toBe('github-budget');
      expect(next.requests.map((q) => q.url)).toEqual([API]);
    }
  });

  // protects=without a token the raw URL stays (the unauthenticated API allows only 60 an hour per IP), unchanged
  // and without an Authorization header; fails_when=a token-less raw read is moved to the API or sent a header;
  // no_claim=none.
  it('keeps raw.githubusercontent.com when no token is configured', async () => {
    const none = makeCtx({ source, routes: [route(RAW, reply('{}'))] });
    await request(none.ctx, RAW);
    expect(none.requests.map((q) => [q.url, q.headers.authorization])).toEqual([[RAW, undefined]]);
  });

  // protects=the URL mapping; fails_when=a non-file or ambiguous raw URL is rewritten, or a path loses its encoding;
  // no_claim=none.
  it('maps only plain raw file URLs', () => {
    expect(rawToContentsUrl(RAW)).toBe(CONTENTS);
    expect(
      rawToContentsUrl(
        'https://raw.githubusercontent.com/o/r/0123456789abcdef0123456789abcdef01234567/a%20b/c.json',
      ),
    ).toBe(
      'https://api.github.com/repos/o/r/contents/a%20b/c.json?ref=0123456789abcdef0123456789abcdef01234567',
    );
    expect(rawToContentsUrl('https://raw.githubusercontent.com/o/r/a%26b/x.json')).toBe(
      'https://api.github.com/repos/o/r/contents/x.json?ref=a%26b',
    );
    for (const u of [
      'https://raw.githubusercontent.com/o/r/main',
      'https://raw.githubusercontent.com/o/r/refs/heads/main/x.json',
      'https://raw.githubusercontent.com/o/r/main/x.json?token=1',
      'https://raw.githubusercontent.com/o/r/main//x.json',
      'https://example.test/o/r/main/x.json',
      'not a url',
    ])
      expect(rawToContentsUrl(u), u).toBeNull();
  });
});
