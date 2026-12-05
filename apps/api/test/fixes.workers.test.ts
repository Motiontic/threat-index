import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';

// Workers-runtime tests for GET /v1/fixes and the `fixCommits` field (SPEC fix-commits, AC 9 and 10).
// Signed-in requests use the same stub middleware as public-api.workers.test.ts: it sets the `clerkAuth`
// variable the real getAuth reads, and signs in only with the test header.
const { Hono } = await import('hono');
const { default: fixes } = await import('../src/routes/fixes');
const { default: entries } = await import('../src/routes/entries');
const { createPackagesRoute } = await import('../src/routes/packages');
const app = new Hono();
app.use('/v1/*', async (c, next) => {
  const user = c.req.header('x-test-user');
  c.set('clerkAuth' as never, (() => (user ? { userId: user } : { userId: null })) as never);
  await next();
});
for (const r of [fixes, entries, createPackagesRoute()]) app.route('/', r as never);

const E = env as unknown as {
  DB_VULNS: D1Database;
  DB_ADVISORIES: D1Database;
  DB_SIGNALS: D1Database;
  SETTINGS: KVNamespace;
};

async function get(path: string, user = true) {
  const ctx = createExecutionContext();
  const res = await app.fetch(
    new Request(`https://api.test${path}`, user ? { headers: { 'x-test-user': 'user_1' } } : undefined),
    env as never,
    ctx,
  );
  await waitOnExecutionContext(ctx);
  return res;
}
const json = async (res: Response) => (await res.json()) as any;

type Ev = { source: string; sourceId: string; kind: string };
interface Fix {
  key: string;
  repo?: string;
  sha?: string;
  pr?: number;
  confidence?: 'high' | 'medium' | 'low';
  ecosystems?: string[];
  published?: string | null;
  firstSeen?: string;
  evidence?: Ev[];
}
const OSV: Ev = { source: 'osv', sourceId: 'PYSEC-2098-1', kind: 'git_range' };
const hex = (n: number) => n.toString(16).padStart(40, '0');

async function fix(f: Fix) {
  const repo = f.repo ?? 'https://github.com/acme/lib';
  const ref = f.pr !== undefined ? `pr:${f.pr}` : (f.sha as string);
  const url = f.pr !== undefined ? `${repo}/pull/${f.pr}` : `${repo}/commit/${f.sha}`;
  await E.DB_ADVISORIES.prepare(
    `INSERT INTO fix_commits (vuln_key, repo, ref, sha, pr, url, confidence, evidence, ecosystems, published, first_seen, changed_at)
     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11)`,
  )
    .bind(
      f.key,
      repo,
      ref,
      f.pr !== undefined ? null : f.sha,
      f.pr ?? null,
      url,
      f.confidence ?? 'high',
      JSON.stringify(f.evidence ?? [OSV]),
      JSON.stringify(f.ecosystems ?? ['PyPI']),
      f.published === undefined ? '2024-06-01T00:00:00Z' : f.published,
      f.firstSeen ?? '2026-12-01T00:00:00.000Z',
    )
    .run();
}
async function vuln(key: string) {
  await E.DB_VULNS.prepare(
    "INSERT OR REPLACE INTO vulns (key, kind, title, summary, published, modified, sources) VALUES (?1, 'cve', 'T', 'S', '2024-06-01', '2024-06-02', '[\"nvd\"]')",
  )
    .bind(key)
    .run();
}

beforeEach(async () => {
  await E.DB_ADVISORIES.batch([
    E.DB_ADVISORIES.prepare('DELETE FROM fix_commits'),
    E.DB_ADVISORIES.prepare('DELETE FROM fix_refs'),
    E.DB_ADVISORIES.prepare("DELETE FROM package_advisories WHERE vuln_key LIKE '%-2098-%'"),
    E.DB_ADVISORIES.prepare("DELETE FROM advisories WHERE vuln_key LIKE '%-2098-%'"),
  ]);
  await E.DB_VULNS.prepare("DELETE FROM vulns WHERE key LIKE '%-2098-%'").run();
  const keys = await E.SETTINGS.list({ prefix: 'source:' });
  for (const k of keys.keys) await E.SETTINGS.delete(k.name);
});

/** Follows `cursor` to the end and returns every item, with the number of pages read. */
async function all(qs: string) {
  const items: any[] = [];
  let cursor: string | undefined;
  let pages = 0;
  do {
    const res = await get(`/v1/fixes?${qs}${cursor ? `&cursor=${cursor}` : ''}`);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('private, no-store');
    const body = await json(res);
    items.push(...body.items);
    cursor = body.cursor;
    pages++;
    expect(pages).toBeLessThan(50);
  } while (cursor);
  return { items, pages };
}
const id = (i: any) => `${i.published ?? ''}|${i.vulnKey}|${i.repo}|${i.sha ?? `pr:${i.pr}`}`;

describe('GET /v1/fixes', () => {
  // protects=AC9: since + ecosystem + minConfidence all apply, results are in (published, vuln_key, repo, ref)
  // order, and following cursors returns every matching row exactly once;
  // fails_when=a filter is ignored, a row repeats or goes missing across pages, or the order is wrong;
  // no_claim=performance on the full staging table (no query plan is checked here).
  it('filters by all three, sorts by the keyset, and pages through every row once', async () => {
    const want: string[] = [];
    let n = 0;
    for (const published of ['2023-12-31T00:00:00Z', '2024-01-01T00:00:00Z', '2024-05-05T00:00:00Z']) {
      for (const eco of [['PyPI'], ['npm'], ['PyPI', 'npm']]) {
        for (const confidence of ['high', 'medium'] as const) {
          for (const repo of ['https://github.com/acme/lib', 'https://github.com/acme/app']) {
            n++;
            const f: Fix = {
              key: `CVE-2098-${String(1000 + (n % 4)).padStart(4, '0')}`,
              repo,
              sha: hex(n),
              published,
              ecosystems: eco,
              confidence,
            };
            await fix(f);
            if (published >= '2024-01-01' && eco.includes('PyPI') && confidence === 'high')
              want.push(id({ ...f, vulnKey: f.key }));
          }
        }
      }
    }
    // A PR that matches everything else is not a commit (kind defaults to commit).
    await fix({ key: 'CVE-2098-1000', pr: 5, confidence: 'high', published: '2024-02-02T00:00:00Z' });
    want.sort();
    const { items, pages } = await all('since=2024-01-01&ecosystem=PyPI&minConfidence=high&limit=3');
    expect(pages).toBeGreaterThan(2);
    expect(items.map(id)).toEqual(want);
    for (const i of items) {
      expect(i.confidence).toBe('high');
      expect(i.ecosystems).toContain('PyPI');
      expect(i.published >= '2024-01-01').toBe(true);
    }
    // An alias of the ecosystem is canonicalised.
    expect((await all('since=2024-01-01&ecosystem=pip&minConfidence=high')).items.map(id)).toEqual(want);
  });

  // protects=signed-out callers get nothing; fails_when=the route answers without a user;
  // no_claim=Clerk itself (stubbed here).
  it('signed out is 401', async () => {
    await fix({ key: 'CVE-2098-0001', sha: hex(1) });
    const res = await get('/v1/fixes', false);
    expect(res.status).toBe(401);
    expect(await json(res)).toEqual({ error: 'sign_in_required' });
  });

  // protects=AC9 licence rule: hidden evidence never appears, a row with only hidden evidence is absent, and
  // credits name only visible sources; fails_when=a hidden source id or record id leaks anywhere in the body;
  // no_claim=the licence status of real sources (the registry decides).
  it('removes hidden evidence and rows left with none', async () => {
    await fix({
      key: 'CVE-2098-0001',
      sha: hex(1),
      evidence: [OSV, { source: 'vulncheck', sourceId: 'VC-SECRET-1', kind: 'ref_fix' }],
    });
    await fix({
      key: 'CVE-2098-0002',
      sha: hex(2),
      evidence: [{ source: 'vulncheck', sourceId: 'VC-SECRET-2', kind: 'ref_fix' }],
    });
    await fix({
      key: 'CVE-2098-0003',
      sha: hex(3),
      evidence: [{ source: 'github-advisory-db', sourceId: 'GHSA-2098-hide', kind: 'ref_fix' }],
    });
    let body = await json(await get('/v1/fixes?minConfidence=low'));
    expect(body.items.map((i: any) => i.vulnKey)).toEqual(['CVE-2098-0001', 'CVE-2098-0003']);
    expect(body.items[0].evidence).toEqual([OSV]);
    expect(JSON.stringify(body)).not.toContain('vulncheck');
    expect(JSON.stringify(body)).not.toContain('VC-SECRET');
    expect(body.credits.map((c: any) => c.sourceId).sort()).toEqual(['github-advisory-db', 'osv']);
    // A KV override hides a source that is on by default.
    await E.SETTINGS.put('source:github-advisory-db', '{"display":"hidden"}');
    body = await json(await get('/v1/fixes?minConfidence=low'));
    expect(body.items.map((i: any) => i.vulnKey)).toEqual(['CVE-2098-0001']);
    expect(JSON.stringify(body)).not.toContain('GHSA-2098-hide');
    expect(body.credits.map((c: any) => c.sourceId)).toEqual(['osv']);
  });

  // protects=bad input is refused with the documented body before any read; fails_when=a bad value is accepted
  // or the error names the wrong parameter; no_claim=every invalid form (see fixes-params.test.ts).
  it('answers 400 bad_param naming the parameter', async () => {
    for (const [qs, param] of [
      ['since=2024-1-1', 'since'],
      ['ecosystem=cobol', 'ecosystem'],
      ['limit=501', 'limit'],
      ['cursor=bogus', 'cursor'],
      ['kind=tag', 'kind'],
    ]) {
      const res = await get(`/v1/fixes?${qs}`);
      expect(res.status).toBe(400);
      expect(await json(res)).toEqual({ error: 'bad_param', param });
    }
  });

  // protects=seenSince filters and sorts by first_seen; kind=pr and kind=any; vuln resolves an alias to its key
  // a cold id is looked up as itself, and a cold GHSA id through fix_refs; fails_when=any of these returns the wrong rows or order;
  // no_claim=AC9's published ordering (the first test).
  it('seenSince, kind and vuln', async () => {
    await fix({ key: 'CVE-2098-0001', sha: hex(1), firstSeen: '2026-12-03T00:00:00.000Z' });
    await fix({ key: 'CVE-2098-0002', sha: hex(2), firstSeen: '2026-12-02T00:00:00.000Z' });
    await fix({ key: 'CVE-2098-0003', sha: hex(3), firstSeen: '2026-11-01T00:00:00.000Z' });
    await fix({ key: 'CVE-2098-0001', pr: 9, confidence: 'low' });
    const seen = await all('seenSince=2026-12-01T00:00:00Z&limit=1');
    expect(seen.items.map((i: any) => i.vulnKey)).toEqual(['CVE-2098-0002', 'CVE-2098-0001']);

    expect((await json(await get('/v1/fixes?kind=pr'))).items).toEqual([]); // the PR is low
    const prs = await json(await get('/v1/fixes?kind=pr&minConfidence=low'));
    expect(prs.items.map((i: any) => [i.vulnKey, i.pr, i.sha])).toEqual([['CVE-2098-0001', 9, undefined]]);
    expect((await json(await get('/v1/fixes?kind=any&minConfidence=low'))).items).toHaveLength(4);

    await vuln('CVE-2098-0002');
    await E.DB_ADVISORIES.prepare(
      "INSERT INTO advisories (source, source_id, vuln_key, status, published, modified) VALUES ('alias', 'PYSEC-2098-77', 'CVE-2098-0002', 'active', '2024-01-01', '2024-01-01')",
    ).run();
    const byAlias = await json(await get('/v1/fixes?vuln=PYSEC-2098-77'));
    expect(byAlias.items.map((i: any) => i.vulnKey)).toEqual(['CVE-2098-0002']);
    const cold = await json(await get('/v1/fixes?vuln=cve-2098-0003'));
    expect(cold.items.map((i: any) => i.vulnKey)).toEqual(['CVE-2098-0003']);
    expect((await json(await get('/v1/fixes?vuln=CVE-2098-9999'))).items).toEqual([]);
    // A cold GHSA record keyed by its CVE alias is found by its own id (R8, review).
    await E.DB_ADVISORIES.prepare(
      "INSERT INTO fix_refs (source, source_id, repo, ref, vuln_key, kind, record_modified) VALUES ('github-advisory-db', 'GHSA-2222-3333-4444', 'https://github.com/acme/lib', ?1, 'CVE-2098-0003', 'ref_fix', 'm')",
    )
      .bind(hex(3))
      .run();
    const byGhsa = await json(await get('/v1/fixes?vuln=GHSA-2222-3333-4444'));
    expect(byGhsa.items.map((i: any) => i.vulnKey)).toEqual(['CVE-2098-0003']);
  });

  // protects=rows with no published date are paged too (they sort first); fails_when=a NULL-dated row is
  // skipped or repeated by the cursor; no_claim=that such rows exist in production.
  it('pages across rows with no published date', async () => {
    for (let i = 1; i <= 4; i++) await fix({ key: `CVE-2098-000${i}`, sha: hex(i), published: null });
    await fix({ key: 'CVE-2098-0005', sha: hex(5) });
    const { items } = await all('limit=2');
    expect(items.map((i: any) => i.vulnKey)).toEqual([
      'CVE-2098-0001',
      'CVE-2098-0002',
      'CVE-2098-0003',
      'CVE-2098-0004',
      'CVE-2098-0005',
    ]);
    expect(items[0]).not.toHaveProperty('published');
  });
});

describe('fixCommits on entries and package records', () => {
  // protects=AC10: the signed-in entry body carries fixCommits (high, then medium, then low; at most 20; hidden
  // evidence removed) and credits its sources, while the preview body has no such field;
  // fails_when=the field is missing, unordered, uncapped, leaks hidden data, or appears in the preview;
  // no_claim=the web page's rendering of it (the web does not show it yet).
  it('full body has fixCommits; preview does not', async () => {
    const k = 'CVE-2098-0100';
    await vuln(k);
    await fix({ key: k, sha: hex(1), confidence: 'low' });
    await fix({ key: k, sha: hex(2), confidence: 'medium' });
    await fix({ key: k, sha: hex(3), confidence: 'high' });
    await fix({
      key: k,
      sha: hex(4),
      confidence: 'high',
      evidence: [{ source: 'vulncheck', sourceId: 'VC-SECRET-3', kind: 'ref_fix' }],
    });
    for (let i = 10; i < 40; i++)
      await fix({ key: k, sha: hex(i), confidence: 'low', published: '2025-01-01T00:00:00Z' });

    const full = await json(await get(`/v1/entries/${k}`));
    expect(full.access).toBe('full');
    const fc = full.entry.fixCommits;
    expect(fc).toHaveLength(20);
    expect(fc.slice(0, 3).map((f: any) => [f.sha, f.confidence])).toEqual([
      [hex(3), 'high'],
      [hex(2), 'medium'],
      [hex(1), 'low'],
    ]);
    expect(fc[0]).toMatchObject({ vulnKey: k, repo: 'https://github.com/acme/lib', evidence: [OSV] });
    expect(JSON.stringify(full)).not.toContain('VC-SECRET');
    expect(full.entry.credits.map((c: any) => c.sourceId)).toContain('osv');

    const preview = await json(await get(`/v1/entries/${k}`, false));
    expect(preview.access).toBe('preview');
    expect(preview.entry).not.toHaveProperty('fixCommits');
    expect(JSON.stringify(preview)).not.toContain('acme/lib');
  });

  // protects=a cold id (package records only) also gets fixCommits; fails_when=the field is missing there or
  // ignores licence filtering; no_claim=the records part of that answer (packages-check.workers.test.ts).
  it('GET /v1/packages/advisories/:id includes fixCommits for a cold id', async () => {
    const k = 'CVE-2098-0200';
    await E.DB_ADVISORIES.prepare(
      "INSERT INTO package_advisories (source, source_id, vuln_key, status, reviewed, modified) VALUES ('osv', 'PYSEC-2098-200', ?1, 'active', 1, '2024-01-01')",
    )
      .bind(k)
      .run();
    await fix({ key: k, sha: hex(7) });
    await fix({
      key: k,
      sha: hex(8),
      evidence: [{ source: 'vulncheck', sourceId: 'VC-SECRET-4', kind: 'ref_fix' }],
    });
    const res = await get('/v1/packages/advisories/PYSEC-2098-200');
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body.fixCommits.map((f: any) => f.sha)).toEqual([hex(7)]);
    expect(JSON.stringify(body)).not.toContain('VC-SECRET');
  });
});
