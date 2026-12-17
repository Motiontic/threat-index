import { env } from 'cloudflare:workers';
import {
  type HealthJobRow,
  type HealthRunRow,
  healthForAll,
  healthInputs,
  healthSince,
  healthSourceOf,
  SOURCE_HEALTH_QUERIES,
} from '@ti/core/source-health';
import { beforeEach, describe, expect, it } from 'vitest';

const db = env.DB_CONTROL;
const NOW = new Date('2026-12-17T19:00:00.000Z');
const ago = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();

beforeEach(async () => {
  await db.batch([db.prepare('DELETE FROM jobs'), db.prepare('DELETE FROM runs')]);
});

describe('SOURCE_HEALTH_QUERIES on real D1 (control)', () => {
  // protects=the 17 Dec 2026 staging gap: EPSS showed "behind" with its 429,432 rows loaded, because the jobs read
  // counted only first-load / big-file and EPSS's load is its daily epss-diff job; fails_when=a completed epss-diff
  // is not a success for its source, or a job that loads nothing for a source (a fix-commits backfill) is;
  // no_claim=the page that renders it (apps/api tests).
  it('counts a completed epss-diff as a sync, and ignores jobs that load nothing for a source', async () => {
    const job = db.prepare(
      'INSERT INTO jobs (id, kind, source_id, status, created_at, finished_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)',
    );
    await db.batch([
      job.bind('e1', 'epss-diff', 'epss', 'complete', ago(3), ago(2.5)),
      job.bind('b1', 'fix-commits-backfill-cve', 'cve-list', 'failed', ago(1), ago(0.5)),
      job.bind('v1', 'first-load', 'cisa-vulnrichment', 'complete', ago(1), ago(0.7)),
    ]);
    const since = healthSince(NOW);
    const runs = (await db.prepare(SOURCE_HEALTH_QUERIES.runs).bind(since).all<HealthRunRow>()).results;
    const jobs = (await db.prepare(SOURCE_HEALTH_QUERIES.jobs).bind(since).all<HealthJobRow>()).results;
    expect(runs).toEqual([]);
    expect(Object.fromEntries(jobs.map((j) => [j.source_id, [j.status, j.last_success]]))).toEqual({
      epss: ['complete', ago(2.5)],
      'cisa-vulnrichment': ['complete', ago(0.7)],
    });
    const h = healthForAll(
      [healthSourceOf({ id: 'epss', cadence: 'daily', licence: 'on', loadedBy: 'daily-job' })],
      healthInputs(runs, jobs),
      new Map(),
      NOW,
    );
    expect(h.get('epss')?.state).toBe('live');
  });
});
