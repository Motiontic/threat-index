import type { GithubGuard } from '@ti/core/github-budget';
import { githubProcessStop, resetGithubProcessState } from '@ti/patterns/http';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  pkt,
  pktLines,
  REACH_FORBIDDEN_STREAK,
  REACH_GITHUB_PER_TICK,
  REACH_GITHUB_TOTAL_CAP,
  REACH_MAX_ATTEMPTS,
  REACH_RETRY_MS,
  type ReachDeps,
  type ReachResult,
  type ReachSpend,
  type ReachStore,
  type ReachTodo,
  runFixReach,
} from '../src/fix-reach';

const NOW = new Date('2026-12-18T10:20:00.000Z');
const sha = (c: string) => c.repeat(40);
const ON_MAIN = sha('a');
const MISSING = sha('b');
const FORCE_PUSHED = sha('c');
const KERNEL_SHA = sha('d');
const GITLAB_MISSING = sha('e');

/** An in-memory store with the same rules as d1ReachStore: rows to check stay until a result is saved for them. */
class MemoryStore implements ReachStore {
  results = new Map<string, ReachResult & { at: string; attempts: number }>();
  spent: ReachSpend = { github: 0, other: 0, paused: false };
  hourUsed = 0;
  saves = 0;
  constructor(public rows: ReachTodo[]) {}
  async spend() {
    return { ...this.spent };
  }
  async githubHourUsed() {
    return this.hourUsed;
  }
  async todo(host: 'github' | 'other', limit: number, now: Date) {
    const retryBefore = new Date(now.getTime() - REACH_RETRY_MS).toISOString();
    return this.rows
      .filter((r) => r.repo.startsWith('https://github.com/') === (host === 'github'))
      .filter((r) => {
        const done = this.results.get(`${r.repo} ${r.ref}`);
        return (
          !done || (done.status === 'error' && done.at < retryBefore && done.attempts < REACH_MAX_ATTEMPTS)
        );
      })
      .slice(0, limit);
  }
  async save(results: readonly ReachResult[], spent: { github: number; other: number }, now: Date) {
    this.saves++;
    for (const r of results) {
      if (r.final && r.wholeRepo)
        for (const o of this.rows)
          if (o.repo === r.repo && o.ref !== r.ref && !this.results.has(`${o.repo} ${o.ref}`))
            this.results.set(`${o.repo} ${o.ref}`, {
              ...r,
              ref: o.ref,
              at: now.toISOString(),
              attempts: REACH_MAX_ATTEMPTS,
            });
      const before = this.results.get(`${r.repo} ${r.ref}`)?.attempts ?? 0;
      const attempts = r.final ? REACH_MAX_ATTEMPTS : before + (r.status === 'error' ? 1 : 0);
      this.results.set(`${r.repo} ${r.ref}`, { ...r, at: now.toISOString(), attempts });
    }
    this.spent.github += spent.github;
    this.spent.other += spent.other;
  }
  async pause() {
    this.spent.paused = true;
  }
  statusOf(repo: string, ref: string) {
    return this.results.get(`${repo} ${ref}`)?.status;
  }
}

/** A guard that grants `allow` reservations and then refuses, as a guard whose hourly cap or host stop is hit. */
function fakeGuard(allow = Number.POSITIVE_INFINITY) {
  const g = { reserved: 0, refused: 0, recorded: [] as number[], allow };
  const guard: GithubGuard = {
    reserve: async () => {
      if (g.reserved >= g.allow) {
        g.refused++;
        return false;
      }
      g.reserved++;
      return true;
    },
    record: async (status) => {
      g.recorded.push(status);
    },
  };
  return { g, guard };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/** GitHub as the job sees it: acme/lib has main; ON_MAIN is on it, FORCE_PUSHED exists off it, MISSING does not. */
function github(calls: string[], opts: { headWorks?: boolean } = {}) {
  return (url: string, init?: RequestInit): Response => {
    calls.push(`${init?.method ?? 'GET'} ${url}`);
    const u = new URL(url);
    expect(new Headers(init?.headers).get('authorization')).toBe('Bearer tok');
    if (u.pathname === '/repos/acme/lib') return json({ default_branch: 'main' });
    if (u.pathname === '/repos/acme/gone' || u.pathname.startsWith('/repos/acme/gone/'))
      return json({ message: 'Not Found' }, 404);
    const m = /^\/repos\/acme\/lib\/compare\/([^.]+)\.\.\.([0-9a-f]{40})$/.exec(u.pathname);
    if (m) {
      if (m[1] === 'HEAD' && opts.headWorks === false) return json({ message: 'Not Found' }, 404);
      if (m[2] === ON_MAIN) return json({ status: 'behind', ahead_by: 0, behind_by: 3, files: [] });
      if (m[2] === FORCE_PUSHED) return json({ status: 'diverged', ahead_by: 1, behind_by: 9 });
      return json({ message: 'Not Found' }, 404);
    }
    return json({ message: 'unexpected' }, 500);
  };
}

/** A git host speaking protocol v2 with shallow and filter, holding KERNEL_SHA only. */
function gitHost(calls: string[], opts: { v2?: boolean } = {}) {
  return async (url: string, init?: RequestInit): Promise<Response> => {
    calls.push(`${init?.method ?? 'GET'} ${url}`);
    const headers = new Headers(init?.headers);
    expect(headers.get('git-protocol')).toBe('version=2');
    expect(headers.get('authorization')).toBeNull();
    if (url.endsWith('/info/refs?service=git-upload-pack')) {
      const advert = { headers: { 'content-type': 'application/x-git-upload-pack-advertisement' } };
      if (opts.v2 === false)
        return new Response(
          `${pkt('# service=git-upload-pack\n')}0000${pkt(`${sha('f')} HEAD\0multi_ack\n`)}${pkt(
            `${KERNEL_SHA} refs/tags/v1\n`,
          )}0000`,
          advert,
        );
      return new Response(
        `${pkt('# service=git-upload-pack\n')}0000${pkt('version 2\n')}${pkt('ls-refs=unborn\n')}${pkt(
          'fetch=shallow wait-for-done filter\n',
        )}${pkt('object-format=sha1\n')}0000`,
        advert,
      );
    }
    if (url.endsWith('/git-upload-pack')) {
      const body = String(init?.body);
      expect(body).toContain(pkt('deepen 1\n'));
      expect(body).toContain(pkt('filter tree:0\n'));
      if (body.includes(`want ${KERNEL_SHA}`))
        return new Response(
          `${pkt('shallow-info\n')}${pkt(`shallow ${KERNEL_SHA}\n`)}0001${pkt('packfile\n')}\u0001PACK-bytes-not-read`,
        );
      const want = /want ([0-9a-f]{40})/.exec(body)?.[1];
      return new Response(pkt(`ERR upload-pack: not our ref ${want}\n`));
    }
    return new Response('nope', { status: 500 });
  };
}

function deps(
  fetcher: (url: string, init?: RequestInit) => Response | Promise<Response>,
  guard?: GithubGuard,
) {
  return {
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) =>
      fetcher(String(input), init)) as unknown as typeof fetch,
    now: () => NOW,
    wait: async () => {},
    log: () => {},
    userAgent: 'ThreatIndex-test/0.1',
    githubToken: 'tok',
    ...(guard ? { githubGuard: guard } : {}),
  } satisfies ReachDeps;
}

const LIB = 'https://github.com/acme/lib';
const KERNEL = 'https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux';
const GITLAB = 'https://gitlab.example.org/team/proj';

beforeEach(() => resetGithubProcessState());

describe('fix-reach: GitHub', () => {
  it('a commit on the default branch is reachable, with one compare request through the guard', async () => {
    const store = new MemoryStore([{ repo: LIB, ref: ON_MAIN }]);
    const calls: string[] = [];
    const { g, guard } = fakeGuard();
    const out = await runFixReach(store, deps(github(calls), guard));
    expect(calls).toEqual([`GET https://api.github.com/repos/acme/lib/compare/HEAD...${ON_MAIN}?per_page=1`]);
    expect(store.results.get(`${LIB} ${ON_MAIN}`)).toMatchObject({
      status: 'default_branch',
      method: 'github-compare',
    });
    expect(g.reserved).toBe(1);
    expect(g.recorded).toEqual([200]);
    expect(out.githubRequests).toBe(1);
    expect(store.spent.github).toBe(1);
  });

  it('a missing commit (404) is told from a missing repo by asking for the default branch once', async () => {
    const store = new MemoryStore([
      { repo: LIB, ref: MISSING },
      { repo: 'https://github.com/acme/gone', ref: ON_MAIN },
    ]);
    const calls: string[] = [];
    const { g, guard } = fakeGuard();
    await runFixReach(store, deps(github(calls), guard));
    expect(store.statusOf(LIB, MISSING)).toBe('missing');
    expect(store.statusOf('https://github.com/acme/gone', ON_MAIN)).toBe('repo_missing');
    expect(calls).toEqual([
      `GET https://api.github.com/repos/acme/lib/compare/HEAD...${MISSING}?per_page=1`,
      'GET https://api.github.com/repos/acme/lib',
      `GET https://api.github.com/repos/acme/lib/compare/main...${MISSING}?per_page=1`,
      `GET https://api.github.com/repos/acme/gone/compare/HEAD...${ON_MAIN}?per_page=1`,
      'GET https://api.github.com/repos/acme/gone',
    ]);
    // 404s are recorded with the guard (never a stop) and every request was reserved first.
    expect(g.reserved).toBe(calls.length);
    expect(g.recorded).toEqual([404, 200, 404, 404, 404]);
  });

  it('a force-pushed-away commit (still served by SHA, not on the default branch) is not reachable', async () => {
    const store = new MemoryStore([{ repo: LIB, ref: FORCE_PUSHED }]);
    const { guard } = fakeGuard();
    await runFixReach(store, deps(github([]), guard));
    expect(store.results.get(`${LIB} ${FORCE_PUSHED}`)).toMatchObject({ status: 'off_default' });
  });

  it('when GitHub does not take HEAD, the named default branch is used for the rest of the tick', async () => {
    const store = new MemoryStore([
      { repo: LIB, ref: ON_MAIN },
      { repo: LIB, ref: FORCE_PUSHED },
    ]);
    const calls: string[] = [];
    const { guard } = fakeGuard();
    await runFixReach(store, deps(github(calls, { headWorks: false }), guard));
    expect(store.statusOf(LIB, ON_MAIN)).toBe('default_branch');
    expect(store.statusOf(LIB, FORCE_PUSHED)).toBe('off_default');
    expect(calls).toEqual([
      `GET https://api.github.com/repos/acme/lib/compare/HEAD...${ON_MAIN}?per_page=1`,
      'GET https://api.github.com/repos/acme/lib',
      `GET https://api.github.com/repos/acme/lib/compare/main...${ON_MAIN}?per_page=1`,
      `GET https://api.github.com/repos/acme/lib/compare/main...${FORCE_PUSHED}?per_page=1`,
    ]);
  });

  it('the guard stopping mid-run leaves the rest unchecked, and the next tick resumes where it stopped', async () => {
    const rows = [ON_MAIN, FORCE_PUSHED, sha('1'), sha('2'), sha('3')].map((ref) => ({ repo: LIB, ref }));
    const store = new MemoryStore(rows);
    const calls: string[] = [];
    const first = fakeGuard(2);
    const out1 = await runFixReach(store, deps(github(calls), first.guard));
    expect(out1.checked).toBe(2);
    expect(out1.githubStopped).toMatch(/github-budget/);
    expect(first.g.refused).toBe(1);
    expect(calls).toHaveLength(2); // the refused request was never sent
    expect([...store.results.keys()]).toEqual([`${LIB} ${ON_MAIN}`, `${LIB} ${FORCE_PUSHED}`]);
    expect(store.spent.github).toBe(2);

    const second = fakeGuard();
    const out2 = await runFixReach(store, deps(github(calls), second.guard));
    expect(out2.checked).toBe(3);
    // Only the three rows left were asked about: nothing was checked twice.
    const asked = new Set(calls.slice(2).flatMap((c) => /\.\.\.([0-9a-f]{40})/.exec(c)?.[1] ?? []));
    expect([...asked]).toEqual([sha('1'), sha('2'), sha('3')]);
    expect(store.results.size).toBe(5);
    expect(store.statusOf(LIB, sha('1'))).toBe('missing');

    // Idempotent: a third tick finds nothing to do and sends nothing.
    const n = calls.length;
    const out3 = await runFixReach(store, deps(github(calls), fakeGuard().guard));
    expect(out3.checked).toBe(0);
    expect(calls).toHaveLength(n);
  });

  it('a rate-limit 403 ends the tick and leaves the row for later', async () => {
    const store = new MemoryStore([
      { repo: LIB, ref: ON_MAIN },
      { repo: LIB, ref: FORCE_PUSHED },
    ]);
    const { g, guard } = fakeGuard();
    let n = 0;
    const out = await runFixReach(
      store,
      deps((url, init) => {
        n++;
        if (n === 2) return json({ message: 'You have exceeded a secondary rate limit' }, 403);
        return github([])(url, init);
      }, guard),
    );
    expect(out.checked).toBe(1);
    expect(out.githubStopped).toMatch(/403/);
    expect(g.recorded).toEqual([200, 403]);
    expect(store.statusOf(LIB, FORCE_PUSHED)).toBeUndefined();
  });

  for (const [kind, headers, body] of [
    ['remaining 0', { 'x-ratelimit-remaining': '0', 'x-ratelimit-limit': '5000' }, { message: 'Forbidden' }],
    ['Retry-After', { 'retry-after': '60' }, { message: 'Forbidden' }],
    ['primary limit body', {}, { message: 'API rate limit exceeded for installation ID 1.' }],
  ] as const) {
    it(`a rate-limit 403 (${kind}) ends the tick, stops the host and leaves the row for later`, async () => {
      const store = new MemoryStore([
        { repo: LIB, ref: ON_MAIN },
        { repo: LIB, ref: FORCE_PUSHED },
      ]);
      const { g, guard } = fakeGuard();
      const out = await runFixReach(
        store,
        deps(
          () =>
            new Response(JSON.stringify(body), {
              status: 403,
              headers: { 'content-type': 'application/json', ...headers },
            }),
          guard,
        ),
      );
      expect(out.checked).toBe(0);
      expect(out.githubStopped).toMatch(/403/);
      expect(g.recorded).toEqual([403]);
      expect(store.statusOf(LIB, ON_MAIN)).toBeUndefined();
      expect(githubProcessStop(NOW, 'api.github.com')).not.toBeNull();
    });
  }

  it('a 403 about the repo (SSO, blocked, DMCA) closes every commit of that repo and the tick goes on', async () => {
    const SSO = 'https://github.com/acme/sso';
    const DMCA = 'https://github.com/acme/dmca';
    const store = new MemoryStore([
      { repo: SSO, ref: ON_MAIN },
      { repo: SSO, ref: FORCE_PUSHED },
      { repo: DMCA, ref: ON_MAIN },
      { repo: SSO, ref: MISSING },
      { repo: LIB, ref: ON_MAIN },
    ]);
    const calls: string[] = [];
    const answer = (url: string) => {
      calls.push(url);
      if (url.includes('/acme/sso/'))
        return json({ message: 'Resource protected by organization SAML enforcement.' }, 403);
      if (url.includes('/acme/dmca/')) return json({ message: 'Repository access blocked', block: {} }, 403);
      return json({ status: 'behind' });
    };
    const { g, guard } = fakeGuard();
    const out = await runFixReach(store, deps(answer, guard));
    // One request per forbidden repo, then the tick goes on: GitHub is not stopped.
    expect(calls).toEqual([
      `https://api.github.com/repos/acme/sso/compare/HEAD...${ON_MAIN}?per_page=1`,
      `https://api.github.com/repos/acme/dmca/compare/HEAD...${ON_MAIN}?per_page=1`,
      `https://api.github.com/repos/acme/lib/compare/HEAD...${ON_MAIN}?per_page=1`,
    ]);
    expect(g.recorded).toEqual([403, 403, 200]);
    expect(out.githubStopped).toBeUndefined();
    expect(githubProcessStop(NOW, 'api.github.com')).toBeNull();
    expect(store.statusOf(LIB, ON_MAIN)).toBe('default_branch');
    for (const ref of [ON_MAIN, FORCE_PUSHED, MISSING])
      expect(store.results.get(`${SSO} ${ref}`)).toMatchObject({
        status: 'error',
        attempts: REACH_MAX_ATTEMPTS,
      });
    expect(store.results.get(`${DMCA} ${ON_MAIN}`)).toMatchObject({
      status: 'error',
      attempts: REACH_MAX_ATTEMPTS,
    });
    // Later: neither repo is asked about again.
    resetGithubProcessState();
    const later = new Date(NOW.getTime() + 2 * REACH_RETRY_MS);
    await runFixReach(store, { ...deps(answer, fakeGuard().guard), now: () => later });
    expect(calls).toHaveLength(3);
  });

  it('403s for several repos in a row look like a refused token: nothing is closed and the job pauses', async () => {
    // protects=review of PR #91: a 403 that refuses the whole token (suspended account, login lockout, edge block)
    // must not close every repo it meets; fails_when=repos are closed for good, or the job keeps asking GitHub;
    // no_claim=GitHub's wording for such a 403 (the guard stops on the ones it names, github-budget tests).
    const repos = ['one', 'two', 'three', 'four'].map((o) => `https://github.com/${o}/lib`);
    const store = new MemoryStore(repos.map((repo) => ({ repo, ref: ON_MAIN })));
    const calls: string[] = [];
    const out = await runFixReach(
      store,
      deps((url) => {
        calls.push(url);
        return json({ message: 'Access denied' }, 403);
      }, fakeGuard().guard),
    );
    expect(calls).toHaveLength(REACH_FORBIDDEN_STREAK);
    expect(out.githubStopped).toMatch(/403 in a row/);
    expect(store.results.size).toBe(0);
    expect((await store.spend()).paused).toBe(true);
  });

  it("one owner's blocked repos side by side are closed, not a pause; a check with no GitHub answer keeps them held", async () => {
    // protects=review round 2 of PR #91: repos come in repo order, so an org's blocked repos are adjacent; they must
    // be closed rather than pause the job after every unpause; fails_when=three 403s from one owner pause the job,
    // or a row that got no GitHub answer (unsupported) closes held repos; no_claim=the store's UPDATE (Workers test).
    const blocked = ['a', 'b', 'c', 'd'].map((r) => `https://github.com/acme/${r}`);
    const store = new MemoryStore([
      ...blocked.map((repo) => ({ repo, ref: ON_MAIN })),
      { repo: 'https://github.com/acme/e', ref: 'not-a-sha' },
    ]);
    const calls: string[] = [];
    const out = await runFixReach(
      store,
      deps((url) => {
        calls.push(url);
        return json({ message: 'Repository access blocked' }, 403);
      }, fakeGuard().guard),
    );
    expect(calls).toHaveLength(4);
    expect((await store.spend()).paused).toBe(false);
    expect(out.githubStopped).toBeUndefined();
    expect(store.statusOf('https://github.com/acme/e', 'not-a-sha')).toBe('unsupported');
    for (const repo of blocked)
      expect(store.results.get(`${repo} ${ON_MAIN}`)).toMatchObject({
        status: 'error',
        attempts: REACH_MAX_ATTEMPTS,
      });
  });

  it('sends nothing to GitHub without a token, past the total cap, while paused, or in a busy hour', async () => {
    const calls: string[] = [];
    const rows = [{ repo: LIB, ref: ON_MAIN }];
    const noToken = new MemoryStore(rows);
    const d = deps(github(calls), fakeGuard().guard);
    expect((await runFixReach(noToken, { ...d, githubToken: undefined })).githubStopped).toMatch(/token/);
    const capped = new MemoryStore(rows);
    capped.spent.github = REACH_GITHUB_TOTAL_CAP;
    expect((await runFixReach(capped, d)).githubStopped).toBe('total cap reached');
    const paused = new MemoryStore(rows);
    paused.spent.paused = true;
    expect((await runFixReach(paused, d)).checked).toBe(0);
    const busy = new MemoryStore(rows);
    busy.hourUsed = 3500;
    expect((await runFixReach(busy, d)).githubStopped).toBe('hour is busy');
    expect(calls).toEqual([]);
  });

  it('takes at most its share per tick and never more than the total cap allows', async () => {
    const rows = Array.from({ length: REACH_GITHUB_PER_TICK + 20 }, (_, i) => ({
      repo: LIB,
      ref: i.toString(16).padStart(40, '0'),
    }));
    const store = new MemoryStore(rows);
    store.spent.github = REACH_GITHUB_TOTAL_CAP - 7;
    const { g, guard } = fakeGuard();
    const out = await runFixReach(store, deps(github([]), guard));
    expect(g.reserved).toBe(7);
    expect(store.spent.github).toBe(REACH_GITHUB_TOTAL_CAP);
    expect(out.githubStopped).toBeDefined();
  });

  it('a 401 (bad token) pauses the job before it spends the budget, and leaves the row unchecked', async () => {
    const store = new MemoryStore([
      { repo: LIB, ref: ON_MAIN },
      { repo: LIB, ref: FORCE_PUSHED },
    ]);
    const calls: string[] = [];
    const out = await runFixReach(
      store,
      deps((url) => {
        calls.push(url);
        return json({ message: 'Bad credentials' }, 401);
      }, fakeGuard().guard),
    );
    expect(calls).toHaveLength(1);
    expect(out.githubStopped).toMatch(/401/);
    expect(store.spent.paused).toBe(true);
    expect(store.results.size).toBe(0);
    // Paused: the next tick sends nothing at all.
    await runFixReach(store, deps(github(calls), fakeGuard().guard));
    expect(calls).toHaveLength(1);
  });

  it("an unexpected 4xx is that row's error, counted against its attempts; the tick goes on", async () => {
    const store = new MemoryStore([
      { repo: LIB, ref: ON_MAIN },
      { repo: LIB, ref: FORCE_PUSHED },
    ]);
    let n = 0;
    const out = await runFixReach(
      store,
      deps((url, init) => (++n === 1 ? json({}, 400) : github([])(url, init)), fakeGuard().guard),
    );
    expect(out.githubStopped).toBeUndefined();
    expect(store.results.get(`${LIB} ${ON_MAIN}`)).toMatchObject({ status: 'error', attempts: 1 });
    expect(store.statusOf(LIB, FORCE_PUSHED)).toBe('off_default');
    expect(store.spent.paused).toBe(false);
  });

  it('a compare too large to read (many changed files) is `off_default`, read no further', async () => {
    const store = new MemoryStore([{ repo: LIB, ref: FORCE_PUSHED }]);
    await runFixReach(
      store,
      deps(
        () =>
          new Response(`{"status":"diverged","files":[${'"x",'.repeat(100_000)}"x"]}`, {
            status: 200,
            headers: { 'content-length': '500001' },
          }),
        fakeGuard().guard,
      ),
    );
    expect(store.statusOf(LIB, FORCE_PUSHED)).toBe('off_default');
  });

  it('`ahead` (a commit beyond the default branch) is off_default; an empty or gone repo is repo_missing', async () => {
    const store = new MemoryStore([
      { repo: LIB, ref: ON_MAIN },
      { repo: 'https://github.com/acme/empty', ref: ON_MAIN },
    ]);
    await runFixReach(
      store,
      deps(
        (url) =>
          url.includes('/acme/empty/')
            ? json({ message: 'Git Repository is empty.' }, 409)
            : json({ status: 'ahead' }),
        fakeGuard().guard,
      ),
    );
    expect(store.statusOf(LIB, ON_MAIN)).toBe('off_default');
    expect(store.statusOf('https://github.com/acme/empty', ON_MAIN)).toBe('repo_missing');
  });

  it('stops starting rows once the tick has run its time, and saves what it did', async () => {
    const rows = [ON_MAIN, FORCE_PUSHED, sha('1')].map((ref) => ({ repo: LIB, ref }));
    const store = new MemoryStore(rows);
    let t = NOW.getTime();
    const d = deps(github([]), fakeGuard().guard);
    const out = await runFixReach(store, {
      ...d,
      // Each read of the clock moves it 3 minutes on.
      now: () => {
        t += 3 * 60_000;
        return new Date(t);
      },
    });
    expect(out.githubStopped).toBe('tick time used');
    expect(out.checked).toBeLessThan(3);
    expect(store.spent.github).toBe(out.githubRequests);
  });

  it('a commit that keeps failing is tried at most REACH_MAX_ATTEMPTS times', async () => {
    const store = new MemoryStore([{ repo: LIB, ref: ON_MAIN }]);
    let at = NOW.getTime();
    for (let i = 0; i < REACH_MAX_ATTEMPTS + 2; i++) {
      await runFixReach(store, { ...deps(() => json({}, 502), fakeGuard().guard), now: () => new Date(at) });
      at += REACH_RETRY_MS + 60_000;
    }
    expect(store.results.get(`${LIB} ${ON_MAIN}`)?.attempts).toBe(REACH_MAX_ATTEMPTS);
  });

  it('a 5xx marks the row as an error, tried again after the retry delay', async () => {
    const store = new MemoryStore([{ repo: LIB, ref: ON_MAIN }]);
    await runFixReach(
      store,
      deps(() => json({}, 502), fakeGuard().guard),
    );
    expect(store.statusOf(LIB, ON_MAIN)).toBe('error');
    expect(await store.todo('github', 10, NOW)).toEqual([]);
    expect(await store.todo('github', 10, new Date(NOW.getTime() + REACH_RETRY_MS + 1))).toHaveLength(1);
  });
});

describe('fix-reach: other git hosts', () => {
  it('asks a v2 server for the one commit, with no token: present is `exists`, absent is `missing`', async () => {
    const store = new MemoryStore([
      { repo: KERNEL, ref: KERNEL_SHA },
      { repo: KERNEL, ref: GITLAB_MISSING },
    ]);
    const calls: string[] = [];
    const out = await runFixReach(store, deps(gitHost(calls), fakeGuard().guard));
    expect(store.results.get(`${KERNEL} ${KERNEL_SHA}`)).toMatchObject({
      status: 'exists',
      method: 'git-upload-pack',
    });
    expect(store.statusOf(KERNEL, GITLAB_MISSING)).toBe('missing');
    // Capabilities once per repo, then one fetch per commit.
    expect(calls).toEqual([
      `GET ${KERNEL}/info/refs?service=git-upload-pack`,
      `POST ${KERNEL}/git-upload-pack`,
      `POST ${KERNEL}/git-upload-pack`,
    ]);
    expect(out.githubRequests).toBe(0);
    expect(out.otherRequests).toBe(3);
    expect(store.spent.other).toBe(3);
  });

  it('a server without protocol v2: a branch or tag tip `exists`, anything else is `unsupported`', async () => {
    const store = new MemoryStore([
      { repo: GITLAB, ref: GITLAB_MISSING },
      { repo: GITLAB, ref: KERNEL_SHA },
    ]);
    const calls: string[] = [];
    await runFixReach(store, deps(gitHost(calls, { v2: false }), fakeGuard().guard));
    expect(store.statusOf(GITLAB, GITLAB_MISSING)).toBe('unsupported');
    expect(store.statusOf(GITLAB, KERNEL_SHA)).toBe('exists');
    // One info/refs for the repo, and no fetch (nothing large is downloaded).
    expect(calls).toEqual([`GET ${GITLAB}/info/refs?service=git-upload-pack`]);
  });

  it('a web page instead of a git advertisement is `unsupported`', async () => {
    const store = new MemoryStore([{ repo: GITLAB, ref: KERNEL_SHA }]);
    await runFixReach(
      store,
      deps(() => new Response('<html>0123</html>', { status: 200 })),
    );
    expect(store.statusOf(GITLAB, KERNEL_SHA)).toBe('unsupported');
  });

  it('a repo whose info/refs redirects is fetched from where it was served, and each hop is counted', async () => {
    const store = new MemoryStore([{ repo: GITLAB, ref: KERNEL_SHA }]);
    const calls: string[] = [];
    const host = gitHost(calls);
    const out = await runFixReach(
      store,
      deps((url, init) => {
        if (url === `${GITLAB}/info/refs?service=git-upload-pack`) {
          calls.push(`GET ${url}`);
          return new Response(null, {
            status: 301,
            headers: { location: `${GITLAB}.git/info/refs?service=git-upload-pack` },
          });
        }
        return host(url, init);
      }),
    );
    expect(store.statusOf(GITLAB, KERNEL_SHA)).toBe('exists');
    expect(calls).toEqual([
      `GET ${GITLAB}/info/refs?service=git-upload-pack`,
      `GET ${GITLAB}.git/info/refs?service=git-upload-pack`,
      `POST ${GITLAB}.git/git-upload-pack`,
    ]);
    expect(out.otherRequests).toBe(3);
  });

  for (const refusal of [403, 418]) {
    it(`a host that answers ${refusal} is left alone for the tick`, async () => {
      const store = new MemoryStore([
        { repo: GITLAB, ref: KERNEL_SHA },
        { repo: `${GITLAB}2`, ref: KERNEL_SHA },
      ]);
      const calls: string[] = [];
      await runFixReach(
        store,
        deps((url) => {
          calls.push(url);
          return new Response('no', { status: refusal });
        }),
      );
      expect(calls).toHaveLength(1);
    });
  }

  it('a host that answers 429 gets no more requests this tick; its rows are tried again later', async () => {
    const store = new MemoryStore([
      { repo: GITLAB, ref: KERNEL_SHA },
      { repo: `${GITLAB}2`, ref: KERNEL_SHA },
    ]);
    const calls: string[] = [];
    await runFixReach(
      store,
      deps((url) => {
        calls.push(url);
        return new Response('slow down', { status: 429 });
      }),
    );
    expect(calls).toHaveLength(1);
    expect(store.statusOf(GITLAB, KERNEL_SHA)).toBe('error');
    expect(store.statusOf(`${GITLAB}2`, KERNEL_SHA)).toBeUndefined();
  });

  it('never follows a redirect to GitHub', async () => {
    const store = new MemoryStore([{ repo: GITLAB, ref: KERNEL_SHA }]);
    const calls: string[] = [];
    await runFixReach(
      store,
      deps((url) => {
        calls.push(url);
        return new Response(null, {
          status: 301,
          headers: { location: 'https://github.com/acme/lib.git/info/refs' },
        });
      }),
    );
    expect(calls).toHaveLength(1);
    expect(store.statusOf(GITLAB, KERNEL_SHA)).toBe('error');
  });
});

describe('pkt-lines', () => {
  it('round-trips and stops at the packfile line', () => {
    const buf = new TextEncoder().encode(`${pkt('a\n')}0000${pkt('packfile\n')}\u0001junk`);
    expect(pktLines(buf)).toEqual(['a', 'packfile']);
    expect(pktLines(new TextEncoder().encode('<html>'))).toEqual([]);
    expect(pkt('done\n')).toBe('0009done\n');
  });
});
