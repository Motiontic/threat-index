import { SOURCE_BY_ID } from '@ti/sources/registry';
import { beforeEach, describe, expect, it } from 'vitest';
import worker from '../src/index';
import { CADENCE_BY_CRON, CONTINUE_CRON, dueSources, plan } from '../src/planner';
import { E, fakeJobs, HOUR, NOW, reset, seedCursor, seedRun } from './helpers';

const CRON = '0 */3 * * *';
const ids = async () => (await dueSources(E, CRON, NOW)).map((d) => d.source.id);

beforeEach(reset);

describe('dueSources', () => {
  it('a success 1 h ago is not due, 4 h ago is, never is', async () => {
    expect(await ids()).toContain('cve-list'); // never run
    await seedRun('r1', 'cve-list', new Date(NOW.getTime() - 1 * HOUR), 'ok');
    expect(await ids()).not.toContain('cve-list');
    await reset();
    await seedRun('r2', 'cve-list', new Date(NOW.getTime() - 4 * HOUR), 'ok');
    expect(await ids()).toContain('cve-list');
  });

  it('a 2.6 h old success is due (30 min slack for cron drift)', async () => {
    await seedRun('r1', 'cve-list', new Date(NOW.getTime() - 2.6 * HOUR), 'unchanged');
    expect(await ids()).toContain('cve-list');
  });

  it('a latest run that failed is due; a young running run is skipped; an old one is not', async () => {
    await seedRun('r1', 'cisa-kev', new Date(NOW.getTime() - 1 * HOUR), 'failed');
    expect(await ids()).toContain('cisa-kev');
    await seedRun('r2', 'osv', new Date(NOW.getTime() - 1 * HOUR), 'running');
    expect(await ids()).not.toContain('osv');
    await seedRun('r3', 'nvd', new Date(NOW.getTime() - 7 * HOUR), 'running');
    expect(await ids()).toContain('nvd');
  });

  it('KV overrides: ingest:false drops an on source, ingest:true adds a wait one, junk keeps wait off', async () => {
    expect(SOURCE_BY_ID.get('ransomware-live')?.licence).toBe('wait');
    expect(await ids()).not.toContain('ransomware-live');
    await E.SETTINGS.put('source:cve-list', '{"ingest":false}');
    await E.SETTINGS.put('source:ransomware-live', '{"ingest":true}');
    await E.SETTINGS.put('source:vulncheck', '{"ingest":"true"}');
    await E.SETTINGS.put('source:zdi', 'not json');
    const got = await ids();
    expect(got).not.toContain('cve-list');
    expect(got).toContain('ransomware-live');
    expect(got).not.toContain('vulncheck');
  });

  it('carries the stored cursor as `from`', async () => {
    await seedCursor('osv', { kind: 'timestamp', value: 't0', etag: 'e0' });
    const due = await dueSources(E, CRON, NOW);
    expect(due.find((d) => d.source.id === 'osv')?.from).toEqual({
      kind: 'timestamp',
      value: 't0',
      etag: 'e0',
    });
    expect(due.find((d) => d.source.id === 'cve-list')?.from).toBeNull();
  });

  it('never plans a source loaded by its daily job (EPSS), on any cron, even never run', async () => {
    for (const cron of Object.keys(CADENCE_BY_CRON)) {
      expect((await dueSources(E, cron, NOW)).map((d) => d.source.id)).not.toContain('epss');
    }
    expect(await ids()).toContain('cisa-vulnrichment'); // has a git pull now; never run
  });

  it('the hourly continue cron plans only a paused git run: a mid-range cursor after a success, none failed or running', async () => {
    const cont = async () => (await dueSources(E, CONTINUE_CRON, NOW)).map((d) => d.source.id);
    const mid = JSON.stringify({ base: 'a'.repeat(40), head: 'b'.repeat(40), done: 40, tip: true });
    expect(await cont()).toEqual([]); // nothing never run, nothing settled
    await seedRun('r1', 'openssf-malicious-packages', new Date(NOW.getTime() - 1 * HOUR), 'ok');
    await seedCursor('openssf-malicious-packages', { kind: 'commit', value: 'a'.repeat(40) });
    expect(await cont()).toEqual([]); // settled at a SHA: waits for its cadence
    await seedCursor('openssf-malicious-packages', { kind: 'commit', value: mid });
    const due = await dueSources(E, CONTINUE_CRON, NOW);
    expect(due.map((d) => d.source.id)).toEqual(['openssf-malicious-packages']);
    expect(due[0]?.from).toEqual({ kind: 'commit', value: mid });
    // A deferred run before any progress is 'skipped': it still goes on next hour from the saved cursor.
    await seedRun('r2', 'openssf-malicious-packages', new Date(NOW.getTime() - 0.5 * HOUR), 'skipped');
    expect(await cont()).toEqual(['openssf-malicious-packages']);
    await seedRun('r3', 'openssf-malicious-packages', new Date(NOW.getTime() - 0.2 * HOUR), 'running');
    expect(await cont()).toEqual([]);
    await seedRun('r4', 'openssf-malicious-packages', new Date(NOW.getTime() - 0.1 * HOUR), 'failed');
    expect(await cont()).toEqual([]);
    // A non-git source with a JSON-looking cursor is never continued here.
    await seedRun('r5', 'osv', new Date(NOW.getTime() - 1 * HOUR), 'ok');
    await seedCursor('osv', { kind: 'timestamp', value: '{"x":1}' });
    expect(await cont()).toEqual([]);
  });

  it('the nightly cron has no sources', async () => {
    expect(await dueSources(E, '30 2 * * *', NOW)).toEqual([]);
  });
});

describe('plan', () => {
  it('sends one step-0 message per due source with distinct ULID run ids', async () => {
    const { sent, queue } = fakeJobs();
    const notify: unknown[] = [];
    const env = { ...E, JOBS: queue, NOTIFY: { send: async (m: unknown) => notify.push(m) } } as never;
    await worker.scheduled({ cron: CRON, scheduledTime: NOW.getTime() } as ScheduledController, env);
    const due = await dueSources(E, CRON, NOW);
    expect(sent.map((m) => m.sourceId).sort()).toEqual(due.map((d) => d.source.id).sort());
    expect(due.length).toBeGreaterThan(0);
    for (const m of sent) {
      expect(m.runId).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/);
      expect(m.step).toBe(0);
      expect(m.from).toBeNull();
    }
    expect(new Set(sent.map((m) => m.runId)).size).toBe(sent.length);
    expect(notify).toHaveLength(1);
  });

  it('notifies only on the 3-hourly cron', async () => {
    const { queue } = fakeJobs();
    const notify: unknown[] = [];
    const env = { ...E, JOBS: queue, NOTIFY: { send: async (m: unknown) => notify.push(m) } } as never;
    await plan({ cron: '0 5 * * 1', scheduledTime: NOW.getTime() } as ScheduledController, env, {
      newId: () => 'x',
    });
    expect(notify).toHaveLength(0);
  });

  it('sends in chunks of at most 100', async () => {
    const sizes: number[] = [];
    const JOBS = { sendBatch: async (m: unknown[]) => void sizes.push(m.length) } as never;
    await plan(
      { cron: CRON, scheduledTime: NOW.getTime() } as ScheduledController,
      { ...E, JOBS, NOTIFY: { send: async () => {} } } as never,
      {
        newId: () => 'id',
      },
    );
    expect(sizes.every((n) => n <= 100)).toBe(true);
  });
});
