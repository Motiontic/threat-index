import type { Cursor } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { fixture } from '../../../test/fixtures';
import { check, fetch, type GitFile } from '../src/git';
import { EXAMPLES, sourceWith } from './examples';
import { cursorOf, type Harness, makeCtx, NOW, reply, route, SHA_A, SHA_B } from './helpers';

const API = 'https://api.github.com/repos/CVEProject/cvelistV5';
const RAW = `https://raw.githubusercontent.com/CVEProject/cvelistV5/${SHA_B}`;
const commitsUrl = `${API}/commits/main`;
const compareRe = (head = SHA_B) =>
  new RegExp(`^${API.replace(/[./]/g, '\\$&')}/compare/${SHA_A}\\.\\.\\.${head}\\?`);
const at = (sha: string): Cursor => ({ kind: 'commit', value: sha });
const source = sourceWith('cve-list');

const record = fixture('cve-list', 'pattern-CVE-2025-3248.json');

function files(n: number, prefix = 'cves/2025/9xxx/CVE-2025-'): Array<{ filename: string; status: string }> {
  return Array.from({ length: n }, (_, i) => ({
    filename: `${prefix}${String(1000 + i)}.json`,
    status: 'added',
  }));
}
/** A compare response that pages its files 100 at a time. */
function pagedCompare(all: Array<{ filename: string; status: string }>, commits = [{ sha: SHA_B }]) {
  return (req: { url: string }) => {
    const page = Number(new URL(req.url).searchParams.get('page') ?? '1');
    return new Response(
      JSON.stringify({
        status: 'ahead',
        total_commits: commits.length,
        commits,
        files: all.slice((page - 1) * 100, page * 100),
      }),
    );
  };
}

function ids(h: Harness): string[] {
  return h.requests.map((r) => r.url);
}

describe('git', () => {
  it('check: a 304 or the same SHA is unchanged; a new SHA is changed; sends the quoted SHA', async () => {
    const a = makeCtx({ source, cursor: at(SHA_A), routes: [route(commitsUrl, reply(null, 304))] });
    expect(await check(a.ctx)).toBe('unchanged');
    expect(a.requests[0]?.headers['if-none-match']).toBe(`"${SHA_A}"`);
    expect(a.requests[0]?.headers.accept).toBe('application/vnd.github.sha');
    const b = makeCtx({ source, cursor: at(SHA_A), routes: [route(commitsUrl, reply(SHA_A))] });
    expect(await check(b.ctx)).toBe('unchanged');
    const c = makeCtx({ source, cursor: at(SHA_A), routes: [route(commitsUrl, reply(SHA_B))] });
    expect(await check(c.ctx)).toBe('changed');
  });

  it('check: a null or mid-run cursor is changed without a request', async () => {
    const a = makeCtx({ source });
    expect(await check(a.ctx)).toBe('changed');
    const mid = {
      kind: 'commit' as const,
      value: JSON.stringify({ base: SHA_A, head: SHA_B, done: 3, tip: true }),
    };
    const b = makeCtx({ source, cursor: mid });
    expect(await check(b.ctx)).toBe('changed');
    expect(a.requests.length + b.requests.length).toBe(0);
  });

  it('fetch with nothing new keeps the cursor', async () => {
    const h = makeCtx({ source, cursor: at(SHA_A), routes: [route(commitsUrl, reply(null, 304))] });
    const r = await fetch(h.ctx);
    expect(r).toMatchObject({ items: [], receipt: null, more: false, nextCursor: at(SHA_A) });
  });

  it('fetch: changed and added files are downloaded, removed ones are not, .py and non-included never', async () => {
    const h = makeCtx({
      source,
      cursor: at(SHA_A),
      runId: 'run-1',
      credentials: { github: 'ghp_SECRET' },
      routes: [
        route(commitsUrl, reply(SHA_B)),
        route(compareRe(), () => new Response(fixture('cve-list', 'pattern-compare.json'))),
        route(
          new RegExp(`^${API.replace(/[./]/g, '\\$&')}/contents/cves/.*\\.json\\?ref=${SHA_B}$`),
          reply(record, 200, { 'content-type': 'application/vnd.github.raw; charset=utf-8' }),
        ),
      ],
    });
    const r = await fetch(h.ctx);
    expect(r.items.map((i) => i.id)).toEqual([
      'cves/2025/3xxx/CVE-2025-3248.json',
      'cves/2025/3xxx/CVE-2025-3249.json',
      'cves/2024/1xxx/CVE-2024-1000.json',
      'cves/2025/4xxx/CVE-2025-4001.json',
    ]);
    const bodies = r.items.map((i) => i.body as GitFile);
    expect(bodies.map((b) => b.status)).toEqual(['modified', 'added', 'removed', 'renamed']);
    expect(bodies[2]?.text).toBeNull();
    expect(bodies[3]?.previousPath).toBe('cves/2025/4xxx/CVE-2025-4000.json');
    expect(bodies[0]?.text).toBe(record);
    expect(ids(h).some((u) => u.endsWith('.py') || u.endsWith('README.md'))).toBe(false);
    expect(ids(h).some((u) => u.includes('CVE-2024-1000'))).toBe(false);
    expect(r).toMatchObject({ more: false, nextCursor: at(SHA_B) });
    expect(r.receipt).toMatchObject({
      source: 'cve-list',
      runId: 'run-1',
      contentType: 'application/x-ndjson',
    });
    const lines = String(r.receipt?.body)
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l));
    expect(lines.length).toBe(4); // compare (for the removed file) + 3 downloads
    expect(lines.every((l) => l.url && l.status && !('headers' in l))).toBe(true);
    // With a token every request goes to api.github.com, raw files included (contents API, raw media type,
    // 18 Dec 2026): raw.githubusercontent.com limits the shared egress IP, which no budget can see. Each request
    // carries the token. No other host ever gets it (github-guard.test.ts).
    expect(h.requests.length).toBeGreaterThan(0);
    for (const q of h.requests) {
      expect(new URL(q.url).host).toBe('api.github.com');
      expect(q.headers.authorization).toBe('Bearer ghp_SECRET');
    }
    expect(h.requests.filter((q) => q.url.includes('/contents/')).map((q) => q.headers.accept)).toEqual([
      'application/vnd.github.raw',
      'application/vnd.github.raw',
      'application/vnd.github.raw',
    ]);
    expect(JSON.stringify(h.logs)).not.toContain('ghp_SECRET');
    expect(JSON.stringify(r)).not.toContain('ghp_SECRET');
  });

  it('fetch: over 40 files gives 40 and more, then the rest', async () => {
    const all = files(45);
    const routes = [
      route(commitsUrl, reply(SHA_B)),
      route(compareRe(), pagedCompare(all)),
      route(/raw\.githubusercontent\.com/, reply(record)),
    ];
    const first = makeCtx({ source, cursor: at(SHA_A), routes });
    const r1 = await fetch(first.ctx);
    expect(r1.items).toHaveLength(40);
    expect(r1.more).toBe(true);
    expect(JSON.parse(cursorOf(r1).value)).toEqual({ base: SHA_A, head: SHA_B, done: 40, tip: true });
    expect(r1.nextCursor?.etag).toBeUndefined();

    const second = makeCtx({ source, cursor: r1.nextCursor, routes });
    expect(await check(second.ctx)).toBe('changed');
    const r2 = await fetch(second.ctx);
    expect(r2.items).toHaveLength(5);
    expect(r2.items[0]?.id).toBe(all[40]?.filename);
    expect(r2).toMatchObject({ more: false, nextCursor: at(SHA_B) });
    // a mid-run cursor does not look the head up again
    expect(ids(second).some((u) => u.includes('/commits/'))).toBe(false);
  });

  it('fetch: a null cursor hands off a first load and starts no downloads', async () => {
    const h = makeCtx({ source, routes: [route(commitsUrl, reply(SHA_B))] });
    const r = await fetch(h.ctx);
    expect(r).toMatchObject({ items: [], receipt: null, more: false, nextCursor: at(SHA_B) });
    expect(r.heavy).toEqual({
      kind: 'first-load',
      sourceId: 'cve-list',
      url: `https://github.com/CVEProject/cvelistV5/archive/${SHA_B}.tar.gz`,
      reason: `none → ${SHA_B}`,
    });
    expect(h.requests).toHaveLength(1);
  });

  it('fetch: diverged, and a base that is gone, are first loads', async () => {
    const diverged = makeCtx({
      source,
      cursor: at(SHA_A),
      routes: [
        route(commitsUrl, reply(SHA_B)),
        route(compareRe(), reply(JSON.stringify({ status: 'diverged', files: [] }))),
      ],
    });
    expect((await fetch(diverged.ctx)).heavy?.kind).toBe('first-load');
    const gone = makeCtx({
      source,
      cursor: at(SHA_A),
      routes: [route(commitsUrl, reply(SHA_B)), route(compareRe(), reply('{}', 404))],
    });
    const r = await fetch(gone.ctx);
    expect(r.heavy?.kind).toBe('first-load');
    expect(r.nextCursor).toEqual(at(SHA_B));
  });

  it('fetch: at the 300-file cap, narrows head to the first commit after base', async () => {
    const first = 'c'.repeat(40);
    const commits = [{ sha: first }, { sha: SHA_B }];
    const routes = [
      route(commitsUrl, reply(SHA_B)),
      route(compareRe(), pagedCompare(files(300), commits)),
      route(compareRe(first), pagedCompare(files(3), [{ sha: first }])),
      route(/raw\.githubusercontent\.com/, reply(record)),
    ];
    const h = makeCtx({ source, cursor: at(SHA_A), routes });
    const r = await fetch(h.ctx);
    expect(r.items).toHaveLength(3);
    expect(r.more).toBe(true);
    expect(JSON.parse(cursorOf(r).value)).toEqual({ base: first, head: first, done: 0, tip: false });
    expect(
      ids(h)
        .filter((u) => u.startsWith('https://raw.'))
        .every((u) => u.includes(`/${first}/`)),
    ).toBe(true);
    // The next step resumes from the narrowed head toward the branch head.
    const next = makeCtx({
      source,
      cursor: r.nextCursor,
      routes: [
        route(commitsUrl, reply(SHA_B)),
        route(new RegExp(`compare/${first}\\.\\.\\.${SHA_B}\\?`), pagedCompare(files(2), [{ sha: SHA_B }])),
        route(/raw\.githubusercontent\.com/, reply(record)),
      ],
    });
    const r2 = await fetch(next.ctx);
    expect(r2).toMatchObject({ more: false, nextCursor: at(SHA_B) });
    expect(r2.items).toHaveLength(2);
  });

  /** GET /repos/{repo}/commits/{sha}: its parents and one page of COMMIT_PAGE (50) files. */
  function commitPages(
    all: Array<{ filename: string; status: string }>,
    parents = [{ sha: SHA_A }],
    link?: string,
  ) {
    return (req: { url: string }) => {
      const page = Number(new URL(req.url).searchParams.get('page') ?? '1');
      return new Response(JSON.stringify({ parents, files: all.slice((page - 1) * 50, page * 50) }), {
        headers: link ? { link } : {},
      });
    };
  }
  const commitRe = (sha: string) =>
    new RegExp(`^${API.replace(/[./]/g, '\\$&')}/commits/${sha}\\?per_page=50&page=`);
  const contentsRe = (sha: string) =>
    new RegExp(`^${API.replace(/[./]/g, '\\$&')}/contents/cves/.*\\.json\\?ref=${sha}$`);

  it('fetch: still capped after narrowing pages the commit file list through the API, in the Worker', async () => {
    const first = 'c'.repeat(40);
    // 120 files: 3 pages of 50, 50, 20. Every 10th file is not data and is skipped.
    const all = files(120).map((f, i) => (i % 10 === 9 ? { ...f, filename: `docs/n${i}.md` } : f));
    const routes = [
      route(commitsUrl, reply(SHA_B)),
      route(compareRe(), pagedCompare(files(300), [{ sha: first }, { sha: SHA_B }])),
      route(compareRe(first), pagedCompare(files(300), [{ sha: first }])),
      route(commitRe(first), commitPages(all)),
      route(contentsRe(first), reply(record, 200, { 'content-type': 'application/vnd.github.raw' })),
    ];
    const h = makeCtx({ source, cursor: at(SHA_A), credentials: { github: 'ghp_SECRET' }, routes });
    const r1 = await fetch(h.ctx);
    expect(r1.heavy).toBeUndefined();
    // Page 1 holds 45 data files; a step reads 40 of them and stops at the 41st (position 44).
    expect(r1.items).toHaveLength(40);
    expect(r1.items[0]?.id).toBe(all[0]?.filename);
    expect(r1.more).toBe(true);
    expect(JSON.parse(cursorOf(r1).value)).toEqual({
      base: SHA_A,
      head: first,
      done: 44,
      tip: false,
      commit: true,
    });
    // Every request is on api.github.com with the token: the list, and each file through the contents API.
    for (const q of h.requests) {
      expect(new URL(q.url).host).toBe('api.github.com');
      expect(q.headers.authorization).toBe('Bearer ghp_SECRET');
    }
    expect(ids(h).filter((u) => u.includes(`/commits/${first}?`))).toEqual([
      `${API}/commits/${first}?per_page=50&page=1`,
    ]);

    // Resumes mid-page from the saved cursor without looking the head up or comparing again.
    const h2 = makeCtx({ source, cursor: r1.nextCursor, credentials: { github: 'ghp_SECRET' }, routes });
    const r2 = await fetch(h2.ctx);
    expect(r2.items.map((i) => i.id)).toEqual(
      all
        .slice(44, 50)
        .filter((_, i) => i !== 5)
        .map((f) => f.filename),
    );
    expect(ids(h2).some((u) => u.includes('/compare/') || u === commitsUrl)).toBe(false);
    expect(JSON.parse(cursorOf(r2).value)).toMatchObject({ done: 50, commit: true });

    // Page 2 (45 data files: 40 now, 5 next), then the last page (18), then the commit is finished.
    const r3 = await fetch(
      makeCtx({ source, cursor: r2.nextCursor, credentials: { github: 'ghp_SECRET' }, routes }).ctx,
    );
    expect(r3.items).toHaveLength(40);
    const r4 = await fetch(
      makeCtx({ source, cursor: r3.nextCursor, credentials: { github: 'ghp_SECRET' }, routes }).ctx,
    );
    expect(r4.items).toHaveLength(5);
    expect(JSON.parse(cursorOf(r4).value)).toMatchObject({ done: 100, commit: true });
    const r5 = await fetch(
      makeCtx({ source, cursor: r4.nextCursor, credentials: { github: 'ghp_SECRET' }, routes }).ctx,
    );
    expect(r5.items).toHaveLength(18);
    // The narrowed commit is done: the next run goes on from it toward the branch head.
    expect(r5.more).toBe(true);
    expect(JSON.parse(cursorOf(r5).value)).toEqual({ base: first, head: first, done: 0, tip: false });
    const seen = [r1, r2, r3, r4, r5].flatMap((r) => r.items.map((i) => i.id));
    expect(seen).toEqual(all.filter((f) => f.filename.endsWith('.json')).map((f) => f.filename));
  });

  it('fetch: one commit at the branch head over the compare cap settles at the head when its list is read', async () => {
    const routes = [
      route(commitsUrl, reply(SHA_B)),
      route(compareRe(), pagedCompare(files(300), [{ sha: SHA_B }])),
      route(commitRe(SHA_B), commitPages(files(30))),
      route(contentsRe(SHA_B), reply(record)),
    ];
    const r = await fetch(
      makeCtx({ source, cursor: at(SHA_A), credentials: { github: 'ghp_SECRET' }, routes }).ctx,
    );
    expect(r.items).toHaveLength(30);
    expect(r).toMatchObject({ more: false, nextCursor: at(SHA_B) });
  });

  it('fetch: the archive stays the fallback when base is not the parent, or the commit has more than 2,950 files', async () => {
    const first = 'c'.repeat(40);
    const base = [
      route(commitsUrl, reply(SHA_B)),
      route(compareRe(), pagedCompare(files(300), [{ sha: first }, { sha: SHA_B }])),
      route(compareRe(first), pagedCompare(files(300), [{ sha: first }])),
    ];
    const merge = makeCtx({
      source,
      cursor: at(SHA_A),
      routes: [...base, route(commitRe(first), commitPages(files(50), [{ sha: 'd'.repeat(40) }]))],
    });
    const r1 = await fetch(merge.ctx);
    expect(r1.items).toEqual([]);
    expect(r1.heavy).toMatchObject({
      kind: 'big-file',
      url: `https://github.com/CVEProject/cvelistV5/archive/${first}.tar.gz`,
    });
    expect(r1.nextCursor).toEqual(at(first));

    const link = `<${API}/commits/${first}?per_page=50&page=2>; rel="next", <${API}/commits/${first}?per_page=50&page=60>; rel="last"`;
    const huge = makeCtx({
      source,
      cursor: at(SHA_A),
      routes: [...base, route(commitRe(first), commitPages(files(50), [{ sha: SHA_A }], link))],
    });
    const r2 = await fetch(huge.ctx);
    expect(r2.heavy?.kind).toBe('big-file');
    expect(r2.heavy?.reason).toContain('more than 2950 files');
    expect(ids(huge).some((u) => u.includes('/contents/'))).toBe(false);
  });

  it('fetch: an oversize file inside a big commit is handed off alone and the commit cursor moves past it', async () => {
    const all = files(3);
    const big = all[0]?.filename ?? '';
    const routes = [
      route(commitsUrl, reply(SHA_B)),
      route(compareRe(), pagedCompare(files(300), [{ sha: SHA_B }])),
      route(commitRe(SHA_B), commitPages(all)),
      route(
        new RegExp(`${big.replace(/[./]/g, '\\$&')}\\?ref=`),
        reply('x'.repeat(20), 200, { 'content-length': String(6 * 1024 * 1024) }),
      ),
      route(contentsRe(SHA_B), reply(record)),
    ];
    const r1 = await fetch(
      makeCtx({ source, cursor: at(SHA_A), credentials: { github: 'ghp_SECRET' }, routes }).ctx,
    );
    expect(r1.items).toEqual([]);
    expect(r1.heavy).toMatchObject({ kind: 'big-file', sourceId: 'cve-list' });
    expect(JSON.parse(cursorOf(r1).value)).toEqual({
      base: SHA_A,
      head: SHA_B,
      done: 1,
      tip: true,
      commit: true,
    });
    const r2 = await fetch(
      makeCtx({ source, cursor: r1.nextCursor, credentials: { github: 'ghp_SECRET' }, routes }).ctx,
    );
    expect(r2.items.map((i) => i.id)).toEqual([all[1]?.filename, all[2]?.filename]);
    expect(r2).toMatchObject({ more: false, nextCursor: at(SHA_B) });
  });

  it('fetch: a file over the size limit is handed off after the items before it', async () => {
    const all = [...files(2), ...files(1, 'cves/2025/8xxx/CVE-2025-')];
    const big = all[1]?.filename ?? '';
    const routes = [
      route(commitsUrl, reply(SHA_B)),
      route(compareRe(), pagedCompare(all)),
      route(
        new RegExp(`${big.replace(/[./]/g, '\\$&')}$`),
        reply('x'.repeat(20), 200, { 'content-length': String(6 * 1024 * 1024) }),
      ),
      route(/raw\.githubusercontent\.com/, reply(record)),
    ];
    const r1 = await fetch(makeCtx({ source, cursor: at(SHA_A), routes }).ctx);
    expect(r1.items).toHaveLength(1);
    expect(r1.more).toBe(true);
    const r2 = await fetch(makeCtx({ source, cursor: r1.nextCursor, routes }).ctx);
    expect(r2.items).toEqual([]);
    expect(r2.heavy).toMatchObject({ kind: 'big-file', sourceId: 'cve-list' });
    expect(r2.heavy?.url).toContain(big);
    expect(JSON.parse(cursorOf(r2).value)).toMatchObject({ done: 2 });
  });

  it('fetch: a source with heavy hands off on a change, with the job kind, and downloads nothing', async () => {
    const heavy = { ...source, heavy: true, pull: { ...EXAMPLES['cve-list'], jobKind: 'big-file' as const } };
    const h = makeCtx({ source: heavy, cursor: at(SHA_A), routes: [route(commitsUrl, reply(SHA_B))] });
    const r = await fetch(h.ctx);
    expect(r.heavy?.kind).toBe('big-file');
    expect(h.requests).toHaveLength(1);
  });

  it('logs once when there is no GitHub token', async () => {
    const h = makeCtx({ source, cursor: at(SHA_A), routes: [route(commitsUrl, reply(SHA_A))] });
    await check(h.ctx);
    await check(h.ctx);
    expect(h.logs.filter((l) => l.msg.includes('no github credential'))).toHaveLength(1);
    expect(h.requests[0]?.headers.authorization).toBeUndefined();
  });

  it('time comes from ctx.now (receipt fetchedAt)', async () => {
    const h = makeCtx({
      source,
      cursor: at(SHA_A),
      routes: [
        route(commitsUrl, reply(SHA_B)),
        route(compareRe(), pagedCompare(files(1))),
        route(/raw\.githubusercontent\.com/, reply(record)),
      ],
    });
    expect((await fetch(h.ctx)).receipt?.fetchedAt).toBe(NOW.toISOString());
  });
});
