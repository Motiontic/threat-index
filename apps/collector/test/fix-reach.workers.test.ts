import { githubGuardFor } from '@ti/core/github-budget';
import { resetGithubProcessState } from '@ti/patterns/http';
import { beforeEach, describe, expect, it } from 'vitest';
import { d1ReachStore, REACH_MAX_ATTEMPTS, REACH_RETRY_MS, runFixReach } from '../src/fix-reach';
import { E, reset } from './helpers';

// protects=the D1 side of fix-reach: the to-do query (advisory silver commits only, own_record first, failed checks
// after the retry delay), the result write (every row of the same repo and commit, grade untouched), the spend row,
// the write meter and the shared GitHub guard (github_budget, github_host_stop); fails_when=a row outside advisory
// silver is checked, a grade changes, a stopped host still gets a request, or the spend is not kept across ticks;
// no_claim=GitHub's real answers (modelled in fix-reach.test.ts).

const NOW = new Date('2026-12-18T10:20:00.000Z');
const sha = (c: string) => c.repeat(40);
const LIB = 'https://github.com/acme/lib';

async function seed(over: Record<string, unknown>) {
  const row = {
    vuln_key: 'CVE-2026-1',
    repo: LIB,
    ref: sha('a'),
    sha: sha('a'),
    pr: null,
    url: `${LIB}/commit/${sha('a')}`,
    confidence: 'high',
    evidence: '[]',
    ecosystems: '[]',
    published: null,
    first_seen: '2026-12-01T00:00:00Z',
    changed_at: '2026-12-01T00:00:00Z',
    origin: 'advisory',
    grade: 'silver',
    own_record: 0,
    ...over,
  };
  if (row.sha !== null && over.ref !== undefined && over.sha === undefined) row.sha = row.ref;
  const cols = Object.keys(row);
  await E.DB_ADVISORIES.prepare(
    `INSERT INTO fix_commits (${cols.join(', ')}) VALUES (${cols.map((_, i) => `?${i + 1}`).join(', ')})`,
  )
    .bind(...Object.values(row))
    .run();
}

const rows = async () =>
  (
    await E.DB_ADVISORIES.prepare(
      'SELECT vuln_key, repo, ref, grade, reachable, reach_status, reach_method, reach_checked_at FROM fix_commits ORDER BY vuln_key, repo, ref',
    ).all<Record<string, unknown>>()
  ).results;

function fakeGithub(calls: string[], answer: (url: string) => Response) {
  return (async (input: RequestInfo | URL) => {
    calls.push(String(input));
    return answer(String(input));
  }) as unknown as typeof fetch;
}

const behind = () =>
  new Response(JSON.stringify({ status: 'behind' }), {
    status: 200,
    headers: { 'x-ratelimit-remaining': '4900', 'x-ratelimit-limit': '5000' },
  });

function deps(fetcher: typeof fetch) {
  return {
    fetch: fetcher,
    now: () => NOW,
    wait: async () => {},
    log: () => {},
    userAgent: 'ThreatIndex-test/0.1',
    githubToken: 'tok',
    githubGuard: githubGuardFor(E.DB_CONTROL),
  };
}

beforeEach(async () => {
  await reset();
  resetGithubProcessState();
  await E.DB_ADVISORIES.prepare('DELETE FROM fix_commits').run();
  await E.DB_CONTROL.prepare('DELETE FROM fix_reach_spend').run();
});

describe('fix-reach over D1', () => {
  it('checks advisory silver commits only, own_record first, and writes every row of the same commit', async () => {
    await seed({ vuln_key: 'CVE-2026-1', ref: sha('a') });
    await seed({ vuln_key: 'CVE-2026-2', ref: sha('a') }); // the same commit under another CVE: one check
    await seed({ vuln_key: 'CVE-2026-3', ref: sha('b'), own_record: 1 });
    await seed({ vuln_key: 'CVE-2026-4', ref: sha('c'), grade: null, confidence: 'medium' });
    await seed({ vuln_key: 'CVE-2026-5', ref: sha('d'), origin: 'cna_git', grade: 'gold' });
    const store = d1ReachStore(E.DB_ADVISORIES, E.DB_CONTROL);
    expect(await store.todo('github', 10, NOW)).toEqual([
      { repo: LIB, ref: sha('b') },
      { repo: LIB, ref: sha('a') },
    ]);
    expect(await store.todo('other', 10, NOW)).toEqual([]);

    const calls: string[] = [];
    const out = await runFixReach(store, deps(fakeGithub(calls, behind)));
    expect(out.checked).toBe(2);
    expect(calls).toHaveLength(2);
    const after = await rows();
    expect(after.map((r) => [r.vuln_key, r.reachable, r.reach_status, r.grade])).toEqual([
      ['CVE-2026-1', 1, 'default_branch', 'silver'],
      ['CVE-2026-2', 1, 'default_branch', 'silver'],
      ['CVE-2026-3', 1, 'default_branch', 'silver'],
      ['CVE-2026-4', null, null, null],
      ['CVE-2026-5', null, null, 'gold'],
    ]);
    expect(after[0]).toMatchObject({ reach_method: 'github-compare', reach_checked_at: NOW.toISOString() });

    // The spend row, the shared hourly count and the write meter all moved.
    expect(
      await E.DB_CONTROL.prepare("SELECT github, other FROM fix_reach_spend WHERE id = 'total'").first(),
    ).toEqual({ github: 2, other: 0 });
    expect(
      await E.DB_CONTROL.prepare('SELECT requests FROM github_budget WHERE hour = ?1')
        .bind(NOW.toISOString().slice(0, 13))
        .first(),
    ).toEqual({ requests: 2 });
    expect(
      (await E.DB_CONTROL.prepare('SELECT d1_writes FROM budget').first<{ d1_writes: number }>())?.d1_writes,
    ).toBeGreaterThan(0);

    // Nothing left: the next tick sends nothing.
    expect(await store.todo('github', 10, NOW)).toEqual([]);
    expect((await runFixReach(store, deps(fakeGithub(calls, behind)))).checked).toBe(0);
    expect(calls).toHaveLength(2);
  });

  it('a stopped api.github.com gets no request; the rows wait and the next tick after the stop checks them', async () => {
    await seed({ ref: sha('a') });
    await E.DB_CONTROL.prepare(
      "INSERT INTO github_host_stop (host, until, reason, at) VALUES ('api.github.com', ?1, 'status 403', ?2)",
    )
      .bind(new Date(NOW.getTime() + 3_600_000).toISOString(), NOW.toISOString())
      .run();
    const store = d1ReachStore(E.DB_ADVISORIES, E.DB_CONTROL);
    const calls: string[] = [];
    const out = await runFixReach(store, deps(fakeGithub(calls, behind)));
    expect(calls).toEqual([]);
    expect(out.githubStopped).toMatch(/github-budget/);
    expect((await rows())[0]?.reach_status).toBeNull();

    await E.DB_CONTROL.prepare('DELETE FROM github_host_stop').run();
    resetGithubProcessState();
    await runFixReach(store, deps(fakeGithub(calls, behind)));
    expect(calls).toHaveLength(1);
    expect((await rows())[0]).toMatchObject({ reachable: 1, reach_status: 'default_branch' });
  });

  it('a 403 about one repo closes that repo, writes no stop, and the tick goes on to the next repo', async () => {
    await seed({ ref: sha('a') });
    await seed({ vuln_key: 'CVE-2026-2', ref: sha('b') });
    await seed({ vuln_key: 'CVE-2026-3', repo: 'https://github.com/acme/other', ref: sha('c') });
    const store = d1ReachStore(E.DB_ADVISORIES, E.DB_CONTROL);
    const calls: string[] = [];
    const answer = (url: string) =>
      url.includes('/acme/lib/')
        ? new Response('{"message":"Repository access blocked"}', {
            status: 403,
            headers: { 'x-ratelimit-remaining': '4899', 'x-ratelimit-limit': '5000' },
          })
        : behind();
    await runFixReach(store, deps(fakeGithub(calls, answer)));
    expect(calls).toHaveLength(2);
    expect((await E.DB_CONTROL.prepare('SELECT host FROM github_host_stop').all()).results).toEqual([]);
    expect(
      (
        await E.DB_ADVISORIES.prepare(
          'SELECT reach_status, reach_attempts FROM fix_commits ORDER BY vuln_key',
        ).all()
      ).results,
    ).toEqual([
      { reach_status: 'error', reach_attempts: REACH_MAX_ATTEMPTS },
      { reach_status: 'error', reach_attempts: REACH_MAX_ATTEMPTS },
      { reach_status: 'default_branch', reach_attempts: 0 },
    ]);
  });

  it('a rate-limit 403 stops the host in ti_control for every Worker, and its row waits', async () => {
    await seed({ ref: sha('a') });
    await seed({ vuln_key: 'CVE-2026-3', repo: 'https://github.com/acme/other', ref: sha('c') });
    const store = d1ReachStore(E.DB_ADVISORIES, E.DB_CONTROL);
    const calls: string[] = [];
    const limited = () =>
      new Response('{"message":"API rate limit exceeded"}', {
        status: 403,
        headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-limit': '5000' },
      });
    const out = await runFixReach(store, deps(fakeGithub(calls, limited)));
    expect(calls).toHaveLength(1);
    expect(out.githubStopped).toMatch(/github-budget/);
    expect(
      (await E.DB_CONTROL.prepare('SELECT host FROM github_host_stop ORDER BY host').all<{ host: string }>())
        .results,
    ).toEqual([{ host: '*' }, { host: 'api.github.com' }]);
    expect((await rows()).map((r) => r.reach_status)).toEqual([null, null]);
  });

  it('a failed check comes back after the retry delay; a paused job does nothing', async () => {
    await seed({ ref: sha('a') });
    const store = d1ReachStore(E.DB_ADVISORIES, E.DB_CONTROL);
    await runFixReach(store, deps(fakeGithub([], () => new Response('{}', { status: 502 }))));
    expect((await rows())[0]).toMatchObject({ reachable: null, reach_status: 'error' });
    expect(await store.todo('github', 10, NOW)).toEqual([]);
    const later = new Date(NOW.getTime() + REACH_RETRY_MS + 60_000);
    expect(await store.todo('github', 10, later)).toEqual([{ repo: LIB, ref: sha('a') }]);

    await E.DB_CONTROL.prepare("UPDATE fix_reach_spend SET paused = 1 WHERE id = 'total'").run();
    const calls: string[] = [];
    expect((await runFixReach(store, { ...deps(fakeGithub(calls, behind)), now: () => later })).checked).toBe(
      0,
    );
    expect(calls).toEqual([]);
  });

  it('the to-do query and the result UPDATE go through the partial index, not a table scan', async () => {
    const plan = async (sql: string, ...binds: unknown[]) =>
      (
        await E.DB_ADVISORIES.prepare(`EXPLAIN QUERY PLAN ${sql}`)
          .bind(...binds)
          .all<{ detail: string }>()
      ).results
        .map((r) => r.detail)
        .join(' | ');
    const update = await plan(
      `UPDATE fix_commits SET reachable = 1
       WHERE origin = 'advisory' AND grade = 'silver' AND (reach_checked_at IS NULL OR reach_status = 'error')
         AND repo = ?1 AND ref = ?2`,
      LIB,
      sha('a'),
    );
    expect(update).toMatch(/fix_commits_reach_todo/);
    expect(update).not.toMatch(/SCAN fix_commits\b(?! USING)/);
    const todo = await plan(
      `SELECT repo, ref FROM fix_commits
       WHERE origin = 'advisory' AND grade = 'silver' AND (reach_checked_at IS NULL OR reach_status = 'error')
         AND (reach_checked_at IS NULL OR (reach_checked_at < ?1 AND reach_attempts < ?2))`,
      NOW.toISOString(),
      3,
    );
    expect(todo).toMatch(/fix_commits_reach_todo/);
  });

  it('counts failed attempts and gives up after REACH_MAX_ATTEMPTS; a 401 pauses the job', async () => {
    await seed({ ref: sha('a') });
    const store = d1ReachStore(E.DB_ADVISORIES, E.DB_CONTROL);
    let at = NOW.getTime();
    for (let i = 0; i < REACH_MAX_ATTEMPTS + 1; i++) {
      await runFixReach(store, {
        ...deps(fakeGithub([], () => new Response('{}', { status: 502 }))),
        now: () => new Date(at),
      });
      at += REACH_RETRY_MS + 60_000;
    }
    expect((await E.DB_ADVISORIES.prepare('SELECT reach_attempts AS n FROM fix_commits').first())?.n).toBe(
      REACH_MAX_ATTEMPTS,
    );
    expect(await store.todo('github', 10, new Date(at))).toEqual([]);

    await seed({ vuln_key: 'CVE-2026-9', ref: sha('9') });
    const calls: string[] = [];
    await runFixReach(store, {
      ...deps(fakeGithub(calls, () => new Response('{}', { status: 401 }))),
      now: () => new Date(at),
    });
    expect(calls).toHaveLength(1);
    expect(
      await E.DB_CONTROL.prepare("SELECT paused FROM fix_reach_spend WHERE id = 'total'").first(),
    ).toEqual({
      paused: 1,
    });
  });
});
