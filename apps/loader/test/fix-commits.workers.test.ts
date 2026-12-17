import { env } from 'cloudflare:workers';
import { inboxChunkKey, type LoadMessage } from '@ti/core/inbox';
import { databasesFromEnv } from '@ti/db/write';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { consume, type Env } from '../src/consume';
import { deriveFixCommitsFor } from '../src/fix-commits';

/** SPEC fix-commits, acceptance criteria 6–8: the migration, the inbox boundary and the loader's derive. */

const JOB = 'fixjob';
const today = () => new Date().toISOString().slice(0, 10);
const sha = (c: string) => c.repeat(40);
const REPO = 'https://github.com/o/r';

async function gz(text: string): Promise<Uint8Array> {
  const stream = new Blob([new TextEncoder().encode(text)])
    .stream()
    .pipeThrough(new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

let chunkNo = 0;
async function load(lines: object[]) {
  const chunkKey = inboxChunkKey(JOB, chunkNo++);
  await env.BUCKET.put(chunkKey, await gz(`${lines.map((l) => JSON.stringify(l)).join('\n')}\n`));
  const m = {
    body: { jobId: JOB, chunkKey, rows: lines.length, priority: 'steady' },
    attempts: 1,
    ack: vi.fn(),
    retry: vi.fn(),
  };
  const e = {
    DB_CONTROL: env.DB_CONTROL,
    DB_VULNS: env.DB_VULNS,
    DB_ADVISORIES: env.DB_ADVISORIES,
    DB_SIGNALS: env.DB_SIGNALS,
    DB_WORLD: env.DB_WORLD,
    BUCKET: env.BUCKET,
    LOAD: { send: async () => {} },
  } as unknown as Env;
  await consume({ queue: 'ti-load-staging', messages: [m] } as unknown as MessageBatch<LoadMessage>, e);
  return m;
}

const ref = (over: Record<string, unknown>) => ({
  table: 'fix_refs',
  op: 'upsert',
  row: {
    source: 'github-advisory-db',
    source_id: 'GHSA-a',
    repo: REPO,
    ref: sha('a'),
    vuln_key: 'CVE-2026-1',
    kind: 'ref_fix',
    ecosystem: 'npm',
    published: '2026-11-01T00:00:00Z',
    record_modified: '2026-11-02T00:00:00Z',
    ...over,
  },
});
const del = (over: Record<string, unknown>) => ({
  table: 'fix_refs',
  op: 'delete',
  row: { source: 'github-advisory-db', source_id: 'GHSA-a', repo: REPO, ref: sha('a'), ...over },
});

const commits = async () =>
  (
    await env.DB_ADVISORIES.prepare('SELECT * FROM fix_commits ORDER BY vuln_key, repo, ref').all<
      Record<string, unknown>
    >()
  ).results;
const meter = async () =>
  (
    await env.DB_CONTROL.prepare('SELECT d1_writes AS n FROM budget WHERE day = ?1')
      .bind(today())
      .first<{ n: number }>()
  )?.n ?? 0;

beforeEach(async () => {
  await env.DB_ADVISORIES.prepare('DELETE FROM fix_refs').run();
  await env.DB_ADVISORIES.prepare('DELETE FROM fix_commits').run();
  await env.DB_CONTROL.prepare('DELETE FROM budget').run();
  await env.DB_CONTROL.prepare('DELETE FROM jobs').run();
  await env.DB_CONTROL.prepare(
    "INSERT INTO jobs (id, kind, status, created_at) VALUES (?1, 'steady', 'running', '2026-11-23T00:00:00Z')",
  )
    .bind(JOB)
    .run();
  vi.spyOn(console, 'log').mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe('migration 0006 (AC6)', () => {
  // protects=the tables exist with their CHECKs; fails_when=a bad kind, confidence or a row with both sha and pr
  // is accepted; no_claim=staging (applied by `pnpm preview --migrate` / CI).
  it('applies, and the CHECK constraints refuse bad rows', async () => {
    const bad = env.DB_ADVISORIES.prepare(
      "INSERT INTO fix_refs (source, source_id, repo, ref, vuln_key, kind, record_modified) VALUES ('s','i','r','f','v','other','m')",
    );
    await expect(bad.run()).rejects.toThrow(/CHECK/);
    const both = env.DB_ADVISORIES.prepare(
      "INSERT INTO fix_commits (vuln_key, repo, ref, sha, pr, url, confidence, evidence, ecosystems, first_seen, changed_at) VALUES ('v','r','f','abc1234',1,'u','high','[]','[]','t','t')",
    );
    await expect(both.run()).rejects.toThrow(/CHECK/);
    const conf = env.DB_ADVISORIES.prepare(
      "INSERT INTO fix_commits (vuln_key, repo, ref, sha, url, confidence, evidence, ecosystems, first_seen, changed_at) VALUES ('v','r','f','abc1234','u','sure','[]','[]','t','t')",
    );
    await expect(conf.run()).rejects.toThrow(/CHECK/);
  });
});

describe('inbox boundary (AC7)', () => {
  // protects=fix_commits can only be derived; fails_when=a sandbox chunk writes it; no_claim=none beyond protects.
  it('a chunk with a fix_commits row fails and writes nothing', async () => {
    const m = await load([
      {
        table: 'fix_commits',
        op: 'upsert',
        row: {
          vuln_key: 'v',
          repo: REPO,
          ref: sha('a'),
          sha: sha('a'),
          url: 'u',
          confidence: 'high',
          evidence: '[]',
          ecosystems: '[]',
          first_seen: 't',
          changed_at: 't',
        },
      },
    ]);
    expect(m.ack).toHaveBeenCalledOnce();
    expect(await commits()).toEqual([]);
    const j = await env.DB_CONTROL.prepare('SELECT status, error FROM jobs WHERE id = ?1')
      .bind(JOB)
      .first<{ status: string; error: string }>();
    expect(j?.status).toBe('failed');
    expect(j?.error).toMatch(/table not allowed/);
  });
});

describe('derive fix_commits (AC8)', () => {
  // protects=fix_commits follows fix_refs, keeps first_seen, and every write is metered; fails_when=a re-load
  // changes rows, a delete leaves a row behind, or derived writes skip the meter; no_claim=concurrency between
  // two loader isolates (each derive reads the rows current after its own write).
  it('derives rows for two keys, is stable on re-load, and removes a key whose last ref is deleted', async () => {
    const chunk = [
      ref({}),
      ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'ref_web', ecosystem: 'PyPI' }),
      ref({ source_id: 'GHSA-b', vuln_key: 'CVE-2026-2', ref: 'pr:9', kind: 'pr' }),
    ];
    const m = await load(chunk);
    expect(m.ack).toHaveBeenCalledOnce();
    const first = await commits();
    expect(first.map((r) => [r.vuln_key, r.ref, r.confidence, r.sha, r.pr])).toEqual([
      ['CVE-2026-1', sha('a'), 'high', sha('a'), null],
      ['CVE-2026-2', 'pr:9', 'low', null, 9],
    ]);
    expect(first[0]?.url).toBe(`${REPO}/commit/${sha('a')}`);
    expect(first[0]?.ecosystems).toBe('["PyPI","npm"]');
    // 3 fix_refs × 2 units + 2 fix_commits × 3 units
    expect(await meter()).toBe(12);

    await load(chunk);
    expect(await commits()).toEqual(first);

    await load([del({ source_id: 'GHSA-b', ref: 'pr:9' })]);
    const after = await commits();
    expect(after.map((r) => r.vuln_key)).toEqual(['CVE-2026-1']);
    expect(after[0]?.first_seen).toBe(first[0]?.first_seen);
  });

  it('dropping one of two sources lowers confidence but keeps first_seen', async () => {
    await load([ref({}), ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'ref_web' })]);
    const before = await commits();
    await load([del({ source: 'osv', source_id: 'PYSEC-1' })]);
    const after = await commits();
    expect(after[0]?.confidence).toBe('medium');
    expect(after[0]?.first_seen).toBe(before[0]?.first_seen);
  });

  it('a record that moves to a new vuln key recomputes the old key too', async () => {
    await load([ref({ vuln_key: 'GHSA-a' })]);
    expect((await commits()).map((r) => r.vuln_key)).toEqual(['GHSA-a']);
    await load([ref({ vuln_key: 'CVE-2026-1' })]);
    expect((await commits()).map((r) => r.vuln_key)).toEqual(['CVE-2026-1']);
  });

  // protects=R1 (review): two loaders deriving the same key at once converge; fails_when=a plan read before
  // another chunk's fix_refs landed is written last and left in place; no_claim=more than MAX_DERIVE_ROUNDS
  // writers racing on one key (the chunk then fails and is retried).
  it('re-reads after writing, so a fix_refs row that lands mid-derive is not lost', async () => {
    await load([ref({})]);
    expect((await commits()).map((r) => r.confidence)).toEqual(['medium']);
    const dbs = databasesFromEnv(env as unknown as Record<string, unknown>);
    let raced = false;
    const clock = () => {
      if (!raced) {
        raced = true;
        // Another loader's chunk writes a second source for the same commit between our read and our write.
        void env.DB_ADVISORIES.prepare(
          "INSERT INTO fix_refs (source, source_id, repo, ref, vuln_key, kind, ecosystem, published, record_modified) VALUES ('osv', 'PYSEC-9', ?1, ?2, 'CVE-2026-1', 'ref_web', 'PyPI', '2026-11-01T00:00:00Z', 'm')",
        )
          .bind(REPO, sha('a'))
          .run();
      }
      return new Date();
    };
    await env.DB_ADVISORIES.prepare("UPDATE fix_commits SET confidence = 'low'").run();
    const r = await deriveFixCommitsFor(dbs, ['CVE-2026-1'], clock);
    expect(r.rounds).toBeGreaterThanOrEqual(2);
    const after = await commits();
    expect(after.map((x) => x.confidence)).toEqual(['high']);
  });

  // protects=R3 (review): first_seen and changed_at come from the clock read just before the write, not from
  // when the message started; fails_when=a derive stamps any other time; no_claim=D1 commit latency.
  it('stamps first_seen from the clock read at write time', async () => {
    await env.DB_ADVISORIES.prepare(
      "INSERT INTO fix_refs (source, source_id, repo, ref, vuln_key, kind, record_modified) VALUES ('osv', 'PYSEC-7', ?1, ?2, 'CVE-2026-7', 'ref_fix', 'm')",
    )
      .bind(REPO, sha('c'))
      .run();
    const dbs = databasesFromEnv(env as unknown as Record<string, unknown>);
    const at = new Date('2030-01-02T03:04:05.000Z');
    await deriveFixCommitsFor(dbs, ['CVE-2026-7'], () => at);
    const row = (await commits()).find((x) => x.vuln_key === 'CVE-2026-7');
    expect(row?.first_seen).toBe(at.toISOString());
    expect(row?.changed_at).toBe(at.toISOString());
  });
});

describe('reachability (fix-reach)', () => {
  // protects=guard (b) set by the collector's reachability job survives the loader's derive; fails_when=a derive
  // that rewrites the row puts reachable back to NULL or drops reach_status; no_claim=the job itself
  // (apps/collector/test/fix-reach*.test.ts).
  it('a derive that changes the row keeps reachable and the reach columns', async () => {
    await load([ref({})]);
    await env.DB_ADVISORIES.prepare(
      `UPDATE fix_commits SET reachable = 1, reach_status = 'default_branch', reach_method = 'github-compare',
         reach_checked_at = '2026-12-18T10:20:00.000Z'`,
    ).run();
    // A second record names the commit: confidence rises, so the row is written again.
    await load([ref({ source: 'osv', source_id: 'PYSEC-9', kind: 'ref_web', ecosystem: 'PyPI' })]);
    const [row] = await commits();
    expect(row?.confidence).toBe('high');
    expect(row).toMatchObject({
      reachable: 1,
      reach_status: 'default_branch',
      reach_method: 'github-compare',
      reach_checked_at: '2026-12-18T10:20:00.000Z',
    });
    // Still silver: the guards never raise a grade while ADVISORY_GOLD_CLEARED is false.
    expect(row?.grade).toBe('silver');
  });
});
