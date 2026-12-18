import { SOURCE_BY_ID, type SourceConfig } from '@ti/sources/registry';
import { describe, expect, it } from 'vitest';
import {
  check,
  fetch,
  MAX_PR_READS_PER_STEP,
  PAGE,
  REPOS_PER_STEP,
  type RepoAdvisoryItem,
  RULES_VERSION,
} from '../src/repo-advisories';
import { cursorOf, makeCtx, reply, route } from './helpers';

// protects=the repository-advisory source (step 3): every new or updated published advisory of each watched repo is
// handed on once, oldest update first, with own-repo PR merge commits; fails_when=a repo or an old advisory is
// skipped, an advisory is handed on twice, or a PR is read for an advisory that already names its own commit.

const API = 'https://api.github.com/repos';
const SHA = 'c'.repeat(40);
const base = SOURCE_BY_ID.get('github-repo-advisories') as SourceConfig;
const sourceFor = (repos: string[], since?: string): SourceConfig => ({
  ...base,
  pull: { repoAdvisories: { repos, ...(since ? { since } : {}) } },
});
const ALPHABET = '23456789cfghjmpqrvwx';
/** A valid, distinct GHSA id for each n < 160,000. */
const ghsa = (n: number) => {
  let tail = '';
  for (let i = 0, v = n; i < 4; i++, v = Math.floor(v / 20)) tail = ALPHABET[v % 20] + tail;
  return `GHSA-2345-cfgh-${tail}`;
};
/** Advisory n, updated n seconds after a fixed time, so n orders them. */
const adv = (n: number, over: Record<string, unknown> = {}) => ({
  ghsa_id: ghsa(n),
  updated_at: new Date(Date.UTC(2026, 10, 1) + n * 1000).toISOString().replace('.000', ''),
  published_at: '2026-11-01T00:00:00Z',
  summary: `advisory ${n}`,
  description: '',
  ...over,
});
type Adv = ReturnType<typeof adv>;
const listRe = (repo: string) =>
  new RegExp(
    `^${`${API}/${repo}/security-advisories`.replace(/[./]/g, '\\$&')}\\?state=published&sort=updated&direction=asc&per_page=${PAGE}(&after=\\w+)?$`,
  );
/** Serves `list` oldest update first, PAGE to a page, with GitHub-style `after` cursors in a Link header. */
const pages = (list: Adv[]) => (req: { url: string }) => {
  const sorted = [...list].sort((a, b) => (a.updated_at < b.updated_at ? -1 : 1));
  const after = new URL(req.url).searchParams.get('after');
  const start = after ? Number(after.slice(1)) : 0;
  const slice = sorted.slice(start, start + PAGE);
  const headers: Record<string, string> =
    start + PAGE < sorted.length
      ? {
          link: `<https://api.github.com/repositories/1/security-advisories?per_page=${PAGE}&after=p${start + PAGE}>; rel="next"`,
        }
      : {};
  return new Response(JSON.stringify(slice), { headers });
};
const creds = { github: 't0ken' };
const bodies = (items: { body: unknown }[]) => items.map((i) => i.body as RepoAdvisoryItem);

describe('repo-advisories', () => {
  it('check always says changed: no cheap check covers a watchlist', async () => {
    const h = makeCtx({ source: sourceFor(['a/b']) });
    expect(await check(h.ctx)).toBe('changed');
    expect(h.requests).toEqual([]);
  });

  it('hands on each advisory once, oldest update first, with the token; the next pass hands on only what changed', async () => {
    const a1 = adv(1);
    const a2 = adv(2);
    const h = makeCtx({
      source: sourceFor(['own/one', 'own/two']),
      credentials: creds,
      routes: [route(listRe('own/one'), pages([a2, a1])), route(listRe('own/two'), reply('[]'))],
    });
    const r = await fetch(h.ctx);
    expect(bodies(r.items).map((b) => [b.repo, b.advisory.ghsa_id])).toEqual([
      ['own/one', a1.ghsa_id],
      ['own/one', a2.ghsa_id],
    ]);
    expect(h.requests.every((q) => q.headers.authorization === 'Bearer t0ken')).toBe(true);
    expect(r.more).toBe(false);
    expect(r.receipt?.body).toContain('security-advisories');
    const cursor = cursorOf(r);
    expect(JSON.parse(cursor.value)).toEqual({
      v: RULES_VERSION,
      at: 0,
      r: { 'own/one': { c: '', m: `${a2.updated_at} ${a2.ghsa_id}` }, 'own/two': { c: '', m: '' } },
    });

    // a1 is updated: it moves to the end and is handed on again, after the new a3.
    const a1b = adv(1, { updated_at: '2026-11-20T00:00:00Z' });
    const a3 = adv(3);
    const h2 = makeCtx({
      source: sourceFor(['own/one', 'own/two']),
      credentials: creds,
      cursor,
      routes: [route(listRe('own/one'), pages([a1b, a3, a2])), route(listRe('own/two'), reply('[]'))],
    });
    const r2 = await fetch(h2.ctx);
    expect(bodies(r2.items).map((b) => b.advisory.ghsa_id)).toEqual([a3.ghsa_id, a1.ghsa_id]);
  });

  it('a repo with more than one step of advisories resumes from its page cursor and misses none', async () => {
    const list = Array.from({ length: 95 }, (_, i) => adv(i + 1));
    const seen: string[] = [];
    let cursor: ReturnType<typeof cursorOf> | null = null;
    let requests = 0;
    for (let step = 0; step < 5; step++) {
      const h = makeCtx({
        source: sourceFor(['own/big']),
        credentials: creds,
        cursor,
        routes: [route(listRe('own/big'), pages(list))],
      });
      const r = await fetch(h.ctx);
      requests += h.requests.length;
      seen.push(...bodies(r.items).map((b) => b.advisory.ghsa_id));
      cursor = cursorOf(r);
      if (!r.more && r.items.length === 0) break;
    }
    expect(seen).toEqual(list.map((a) => a.ghsa_id));
    // 4 pages; a page a step stopped inside is read again by the next step, and the last page again by the final pass.
    expect(requests).toBeLessThanOrEqual(8);
  });

  it('reads at most REPOS_PER_STEP repos a step and resumes at the next one', async () => {
    const repos = Array.from({ length: REPOS_PER_STEP + 2 }, (_, i) => `own/r${i}`);
    const routes = repos.map((rp) => route(listRe(rp), reply('[]')));
    const h = makeCtx({ source: sourceFor(repos), credentials: creds, routes });
    const r = await fetch(h.ctx);
    expect(h.requests).toHaveLength(REPOS_PER_STEP);
    expect(r.more).toBe(true);
    expect(JSON.parse(cursorOf(r).value).at).toBe(REPOS_PER_STEP);
    const h2 = makeCtx({ source: sourceFor(repos), credentials: creds, cursor: cursorOf(r), routes });
    const r2 = await fetch(h2.ctx);
    expect(h2.requests.map((q) => q.url.split('/')[5])).toEqual([
      `r${REPOS_PER_STEP}`,
      `r${REPOS_PER_STEP + 1}`,
    ]);
    expect(r2.more).toBe(false);
  });

  it('a repo GitHub answers 404 for is skipped, not a failure; one published before `since` is not handed on', async () => {
    const old = adv(4, { published_at: '2023-06-01T00:00:00Z' });
    const h = makeCtx({
      source: sourceFor(['gone/repo', 'own/one'], '2024-01-01'),
      credentials: creds,
      routes: [
        route(listRe('gone/repo'), reply('{"message":"Not Found"}', 404)),
        route(listRe('own/one'), pages([old])),
      ],
    });
    const r = await fetch(h.ctx);
    expect(r.items).toEqual([]);
    // The old one still moves the repo's mark, so it is not looked at again.
    expect(JSON.parse(cursorOf(r).value).r['own/one'].m).toBe(`${old.updated_at} ${old.ghsa_id}`);
  });

  it('reads the merge commit of own-repo PRs, but not for an advisory that already names its own commit', async () => {
    const withPr = adv(5, { description: 'Fixed in own/one#12 and #13.' });
    const withCommit = adv(6, {
      description: `Fix: https://github.com/own/one/commit/${'d'.repeat(40)} (#14)`,
    });
    const h = makeCtx({
      source: sourceFor(['own/one']),
      credentials: creds,
      routes: [
        route(listRe('own/one'), pages([withPr, withCommit])),
        route(
          `${API}/own/one/pulls/12`,
          reply(
            JSON.stringify({
              merged_at: '2026-11-02T00:00:00Z',
              merge_commit_sha: SHA,
              user: { login: 'x' },
            }),
          ),
        ),
        // #13 is an issue: the pulls API says 404.
        route(`${API}/own/one/pulls/13`, reply('{"message":"Not Found"}', 404)),
      ],
    });
    const r = await fetch(h.ctx);
    const got = bodies(r.items);
    expect(got[0]?.prMerges).toEqual([{ pr: 12, sha: SHA, merged_at: '2026-11-02T00:00:00Z' }]);
    expect(got[1]?.prMerges).toBeUndefined();
    expect(h.requests.filter((q) => q.url.includes('/pulls/')).map((q) => q.url.split('/').pop())).toEqual([
      '12',
      '13',
    ]);
    // The receipt keeps only the PR fields used.
    const prPart = String(r.receipt?.body ?? '')
      .split('\n')
      .filter(Boolean)
      .map((l: string) => JSON.parse(l) as { url: string; body: string })
      .find((p: { url: string; body: string }) => p.url.endsWith('/pulls/12'));
    expect(JSON.parse(prPart?.body ?? '{}')).toEqual({
      number: 12,
      merged_at: '2026-11-02T00:00:00Z',
      merge_commit_sha: SHA,
    });
  });

  it('stops before an advisory whose PR reads would pass MAX_PR_READS_PER_STEP, and resumes at it', async () => {
    const many = Array.from({ length: MAX_PR_READS_PER_STEP }, (_, i) =>
      adv(i + 1, { description: `Fixed in #${100 + i * 3}, #${101 + i * 3} and #${102 + i * 3}.` }),
    );
    const routes = [
      route(listRe('own/one'), pages(many)),
      route(/\/pulls\/\d+$/, reply('{"message":"Not Found"}', 404)),
    ];
    const h = makeCtx({ source: sourceFor(['own/one']), credentials: creds, routes });
    const r = await fetch(h.ctx);
    const per = Math.floor(MAX_PR_READS_PER_STEP / 3);
    expect(r.items).toHaveLength(per);
    expect(r.more).toBe(true);
    const state = JSON.parse(cursorOf(r).value);
    expect(state.at).toBe(0);
    expect(state.r['own/one'].m).toBe(`${many[per - 1]?.updated_at} ${many[per - 1]?.ghsa_id}`);
    const h2 = makeCtx({ source: sourceFor(['own/one']), credentials: creds, cursor: cursorOf(r), routes });
    const r2 = await fetch(h2.ctx);
    expect(bodies(r2.items)[0]?.advisory.ghsa_id).toBe(many[per]?.ghsa_id);
  });

  it("reads only PRs the text names as the fix or leaves open, never a bare #N, an origin or another advisory's fix", async () => {
    const a = adv(7, {
      description: [
        'Introduced in PR #20. The fix for GHSA-2345-cfgh-9999 (#21) was incomplete.',
        'Lookup #1 resolves to a public address; attack vector #2 needs a rebinding name.',
        '## Fix',
        'Fixed in #22.',
        '## References',
        '- https://github.com/own/one/pull/23',
      ].join('\n'),
    });
    const h = makeCtx({
      source: sourceFor(['own/one']),
      credentials: creds,
      routes: [
        route(listRe('own/one'), pages([a])),
        route(/\/pulls\/\d+$/, reply('{"message":"Not Found"}', 404)),
      ],
    });
    await fetch(h.ctx);
    // #22 (the fix) first, then #23 (a reference); never #1, #2, #20 or #21.
    expect(h.requests.filter((q) => q.url.includes('/pulls/')).map((q) => q.url.split('/').pop())).toEqual([
      '22',
      '23',
    ]);
  });

  it('a cursor of earlier link rules keeps its place in the pass but reads every repo again from its first page', async () => {
    const a1 = adv(1, { description: 'Fixed in #12.' });
    const old = {
      kind: 'version' as const,
      value: JSON.stringify({
        at: 1,
        r: { 'own/one': { c: '', m: `${a1.updated_at} ${a1.ghsa_id}` }, 'own/two': { c: 'p30', m: 'x' } },
      }),
    };
    const h = makeCtx({
      source: sourceFor(['own/one', 'own/two']),
      credentials: creds,
      cursor: old,
      routes: [
        route(listRe('own/one'), pages([a1])),
        route(listRe('own/two'), reply('[]')),
        route(/\/pulls\/\d+$/, reply('{"message":"Not Found"}', 404)),
      ],
    });
    const r = await fetch(h.ctx);
    // own/two, where the pass was, is listed from its first page; the pass then ends.
    expect(h.requests.map((q) => q.url)).toHaveLength(1);
    expect(h.requests[0]?.url).toMatch(listRe('own/two'));
    expect(h.requests[0]?.url).not.toContain('after=');
    // The next pass hands on own/one's advisory again, under the current rules.
    const h2 = makeCtx({
      source: sourceFor(['own/one', 'own/two']),
      credentials: creds,
      cursor: cursorOf(r),
      routes: [
        route(listRe('own/one'), pages([a1])),
        route(listRe('own/two'), reply('[]')),
        route(/\/pulls\/\d+$/, reply('{"message":"Not Found"}', 404)),
      ],
    });
    const r2 = await fetch(h2.ctx);
    expect(bodies(r2.items).map((b) => b.advisory.ghsa_id)).toEqual([a1.ghsa_id]);
    expect(JSON.parse(cursorOf(r).value).v).toBe(RULES_VERSION);
  });
});
