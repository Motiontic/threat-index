import { env } from 'cloudflare:workers';
import { reserveWrites } from '@ti/core/budget';
import type { InboxRow } from '@ti/core/inbox';
import { beforeEach, describe, expect, it } from 'vitest';
import { planWrites } from '../src/plan';
import { type DatabaseMap, databasesFromEnv, writeRowParts, writeRows } from '../src/write';

/**
 * `writeRows` derives `fix_commits` from any `fix_refs` it writes, whoever calls it (the loader's chunks, the
 * collector's in-Worker steps). Before this, only the loader derived, so `fix_refs` from Worker sources
 * (github-repo-advisories, the incremental osv, ghsa, cve-list and nvd runs) never became fix commits.
 */

const NOW = new Date('2026-12-19T12:00:00Z');
const REPO = 'https://github.com/o/r';
const sha = (c: string) => c.repeat(40);
const dbs = databasesFromEnv(env as unknown as Record<string, unknown>);

const ref = (over: Record<string, unknown> = {}): InboxRow => ({
  table: 'fix_refs',
  op: 'upsert',
  row: {
    source: 'github-repo-advisories',
    source_id: 'GHSA-aaaa-bbbb-cccc',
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

const commits = async () =>
  (
    await env.DB_ADVISORIES.prepare(
      'SELECT vuln_key, repo, ref, confidence, origin FROM fix_commits ORDER BY vuln_key, repo, ref',
    ).all<Record<string, unknown>>()
  ).results;
const meter = async () =>
  (await env.DB_CONTROL.prepare('SELECT SUM(d1_writes) AS n FROM budget').first<{ n: number | null }>())?.n ??
  0;

beforeEach(async () => {
  await env.DB_CONTROL.prepare('DELETE FROM budget').run();
  await env.DB_ADVISORIES.prepare('DELETE FROM fix_refs').run();
  await env.DB_ADVISORIES.prepare('DELETE FROM fix_commits').run();
});

describe('writeRows derives fix_commits from fix_refs', () => {
  // protects=the 19 Dec staging bug (872 of 1,078 github-repo-advisories fix_refs with no fix_commits row);
  // fails_when=writeRows writes fix_refs and leaves fix_commits alone; no_claim=grading (core fix-commits tests).
  it('a steady write of fix_refs leaves the derived fix_commits row', async () => {
    const res = await writeRows(dbs, [ref()], { priority: 'steady', now: NOW });
    expect(res.fixes).toMatchObject({ keys: 1, upserts: 1, deletes: 0 });
    expect(await commits()).toEqual([
      { vuln_key: 'CVE-2026-1', repo: REPO, ref: sha('a'), confidence: 'medium', origin: 'advisory' },
    ]);
  });

  it('grades across sources: a second record naming the commit raises it, as the loader did', async () => {
    await writeRows(dbs, [ref()], { priority: 'steady', now: NOW });
    await writeRows(dbs, [ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'ref_web', ecosystem: 'PyPI' })], {
      priority: 'steady',
      now: NOW,
    });
    expect((await commits()).map((r) => r.confidence)).toEqual(['high']);
  });

  it('deleting the fix_refs row deletes the derived row (the key is read before the write)', async () => {
    await writeRows(dbs, [ref()], { priority: 'steady', now: NOW });
    const del: InboxRow = {
      table: 'fix_refs',
      op: 'delete',
      row: { source: 'github-repo-advisories', source_id: 'GHSA-aaaa-bbbb-cccc', repo: REPO, ref: sha('a') },
    };
    const res = await writeRows(dbs, [del], { priority: 'steady', now: NOW });
    expect(res.fixes).toMatchObject({ deletes: 1 });
    expect(await commits()).toEqual([]);
  });

  it('is idempotent: the same rows again derive nothing new', async () => {
    await writeRows(dbs, [ref()], { priority: 'steady', now: NOW });
    const res = await writeRows(dbs, [ref()], { priority: 'steady', now: NOW });
    expect(res.fixes).toMatchObject({ upserts: 0, deletes: 0 });
    expect(await commits()).toHaveLength(1);
  });

  it('meters the derived writes in the D1 budget', async () => {
    await writeRows(dbs, [ref()], { priority: 'steady', now: NOW });
    // The meter holds the fix_refs row's cost plus the derived fix_commits row's.
    expect(await meter()).toBeGreaterThan(planWrites([ref()]).cost);
  });

  it('a deferred first-load write derives nothing', async () => {
    await reserveWrites(env.DB_CONTROL, 100, 'steady', NOW); // a first-load cap of 100 is used up today
    const res = await writeRows(dbs, [ref()], { priority: 'first-load', now: NOW, firstLoadCap: 100 });
    expect(res.deferred).toBe(true);
    expect(res.fixes).toBeUndefined();
    expect(await commits()).toEqual([]);
  });

  it('rows without fix_refs read nothing from fix_refs and derive nothing', async () => {
    const res = await writeRows(
      dbs,
      [{ table: 'advisories', op: 'upsert', row: { source: 'nvd', source_id: 'Y', modified: 'm' } }],
      { priority: 'steady', now: NOW },
    );
    expect(res.fixes).toBeUndefined();
  });

  // protects=review of #104: a collector step derives once, not once per part; fails_when=each part derives on its
  // own (twice the reads and writes for a key two parts touch); no_claim=the split itself (split-rows.test.ts).
  it('writeRowParts derives once after the last part, for every key any part touched', async () => {
    let reads = 0;
    const counted: DatabaseMap = {
      ...dbs,
      ti_advisories: {
        prepare: (q: string) => {
          if (q.startsWith('SELECT * FROM fix_commits')) reads++;
          return env.DB_ADVISORIES.prepare(q);
        },
        batch: (s: D1PreparedStatement[]) => env.DB_ADVISORIES.batch(s),
      } as unknown as D1Database,
    };
    const res = await writeRowParts(
      counted,
      [[ref()], [ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'ref_web', ecosystem: 'PyPI' })]],
      { priority: 'steady', now: NOW },
    );
    expect(res.fixes).toMatchObject({ keys: 1, upserts: 1, rounds: 2 });
    expect(reads).toBe(2); // one derive: the planning read and the re-read that finds nothing left
    expect((await commits()).map((r) => r.confidence)).toEqual(['high']);
  });
});
