import { SOURCE_BY_ID, SOURCES } from '@ti/sources/registry';
import { beforeEach, describe, expect, it } from 'vitest';
import worker from '../src/index';
import {
  CADENCE_BY_CRON,
  CONTINUE_CRON,
  DAILY_CRON,
  dueSources,
  FIRST_RUN_HEAVY_PER_TICK,
  HELD_REASON,
  isHeavySource,
  plan,
  planSources,
} from '../src/planner';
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
    // A deferred run before any progress is 'deferred': it still goes on next hour from the saved cursor.
    await seedRun('r2', 'openssf-malicious-packages', new Date(NOW.getTime() - 0.5 * HOUR), 'deferred');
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

  // protects=the 18 Dec 2026 staging case: vcdb (daily git) last succeeded 15 Dec and failed 16 and 17 Dec. The
  // planner looked for successes only within twice the longest cadence on the tick (2 days on the daily cron), so
  // vcdb read as never run, joined the first-run heavy cap behind cpe-dictionary and trickest-cve, and was dropped
  // without a run row; fails_when=a source with an old success is treated as a first run (capped, or dropped);
  // no_claim=why the 16 and 17 Dec runs failed (a GitHub stop: packages/patterns tests).
  it('a daily git source whose last success is older than the window is due, not a capped first run', async () => {
    const DAILY = '45 14 * * *';
    const DAY = 24 * HOUR;
    await seedRun('v1', 'vcdb', new Date(NOW.getTime() - 3 * DAY), 'unchanged');
    await seedRun('v2', 'vcdb', new Date(NOW.getTime() - 2 * DAY), 'failed');
    await seedRun('v3', 'vcdb', new Date(NOW.getTime() - 1 * DAY), 'failed');
    await seedCursor('vcdb', { kind: 'commit', value: 'c'.repeat(40) });
    const { due, held } = await planSources(E, DAILY, NOW);
    expect(due.map((d) => d.source.id)).toContain('vcdb');
    expect(due.find((d) => d.source.id === 'vcdb')?.from).toEqual({ kind: 'commit', value: 'c'.repeat(40) });
    expect(held.map((s) => s.id)).not.toContain('vcdb');
    // The never-run heavy daily sources (cpe-dictionary, jvn, trickest-cve) still share the cap among themselves.
    const firstRuns = ['cpe-dictionary', 'jvn', 'trickest-cve'];
    expect(due.filter((d) => firstRuns.includes(d.source.id))).toHaveLength(FIRST_RUN_HEAVY_PER_TICK);
    expect(held.map((s) => s.id).sort()).toEqual(
      firstRuns.filter((id) => !due.some((d) => d.source.id === id)).sort(),
    );
  });

  // protects=a daily GitHub source's first pass goes on each hour; fails_when=it waits a day (isDue) after its run
  // stopped at the GitHub hour (github-repo-advisories, 18 Dec 2026: repo 166 of 225 at 12:30 UTC, next run 19 Dec).
  it('the hourly continue cron also resumes a non-git first pass that stopped at the GitHub hour, from its cursor', async () => {
    const id = 'github-repo-advisories';
    const src = SOURCE_BY_ID.get(id);
    expect(src?.pattern).not.toBe('git');
    expect(src && isHeavySource(src)).toBe(false);
    expect(src?.cadence).toBe('daily');
    const cont = async () => (await dueSources(E, CONTINUE_CRON, NOW)).map((d) => d.source.id);
    const paced = (steps: number) =>
      `github-deferred: the GitHub hourly cap is reached (4000); continues on the next run from the saved cursor (after ${steps} steps)`;
    const cursor = { kind: 'version' as const, value: '{"v":2,"at":166,"r":{}}' };
    await seedRun('g1', id, new Date(NOW.getTime() - 2.5 * HOUR), 'ok', { error: paced(97) });
    expect(await cont()).not.toContain(id); // no cursor to go on from
    await seedCursor(id, cursor);
    // The daily tick a few hours later does not start it: its last success is too young.
    expect((await dueSources(E, '45 14 * * *', NOW)).map((d) => d.source.id)).not.toContain(id);
    const due = await dueSources(E, CONTINUE_CRON, NOW);
    expect(due.map((d) => d.source.id)).toContain(id);
    expect(due.find((d) => d.source.id === id)?.from).toEqual(cursor);
    // A continued run paced before any progress ends 'deferred' (step.ts): it still goes on the next hour.
    await seedRun('g2', id, new Date(NOW.getTime() - 1.5 * HOUR), 'deferred', { error: paced(0) });
    expect(await cont()).toContain(id);
    // A run still running, a failed run, or a stop at the step limit is not continued here.
    await seedRun('g3', id, new Date(NOW.getTime() - 0.3 * HOUR), 'running');
    expect(await cont()).not.toContain(id);
    await seedRun('g4', id, new Date(NOW.getTime() - 0.2 * HOUR), 'failed', { error: 'HTTP 500' });
    expect(await cont()).not.toContain(id);
    await seedRun('g5', id, new Date(NOW.getTime() - 0.1 * HOUR), 'ok', {
      error: 'step limit reached (500)',
    });
    expect(await cont()).not.toContain(id);
  });

  it('the hourly continue cron does not resume a non-git source that finished a pass, or one plan() held back', async () => {
    const id = 'github-repo-advisories';
    const cont = async () => (await dueSources(E, CONTINUE_CRON, NOW)).map((d) => d.source.id);
    const paced =
      'github-deferred: the GitHub hourly cap is reached (4000); continues on the next run (after 4 steps)';
    await seedCursor(id, { kind: 'version', value: '{"v":2,"at":3,"r":{}}' });
    await seedRun('p1', id, new Date(NOW.getTime() - 30 * HOUR), 'ok'); // a finished pass
    await seedRun('p2', id, new Date(NOW.getTime() - 2 * HOUR), 'ok', { error: paced });
    expect(await cont()).not.toContain(id); // a later pass waits for its daily tick
    await reset();
    await seedCursor(id, { kind: 'version', value: '{"v":2,"at":3,"r":{}}' });
    await seedRun('p3', id, new Date(NOW.getTime() - 2 * HOUR), 'ok', { error: paced });
    expect(await cont()).toContain(id); // the same run during a first pass goes on
    // plan()'s `deferred` row (HELD_REASON) is a source that did not start, not one GitHub paced.
    await seedRun('p4', id, new Date(NOW.getTime() - 1 * HOUR), 'deferred', { error: HELD_REASON });
    expect(await cont()).not.toContain(id);
    // The real held case: a heavy non-git source with no success, a cursor, and plan()'s deferred row.
    const heavy = SOURCES.find((s) => s.pattern !== 'git' && isHeavySource(s) && s.pull && !s.loadedBy);
    expect(heavy).toBeDefined();
    const hid = heavy?.id as string;
    await seedCursor(hid, { kind: 'timestamp', value: 't0' });
    await seedRun('p5', hid, new Date(NOW.getTime() - 1 * HOUR), 'deferred', { error: HELD_REASON });
    expect(await cont()).not.toContain(hid);
    // Even with a success and a GitHub pacing stop, a heavy source is left to its own jobs.
    await seedRun('p6', hid, new Date(NOW.getTime() - 0.8 * HOUR), 'ok', { error: paced });
    expect(await cont()).not.toContain(hid);
  });

  // protects=the 19 Dec 2026 staging case: github-repo-advisories' continue run started 18 Dec 19:20 UTC (finished
  // 19:31:49) and the 19 Dec 14:45 daily tick skipped it (~19.4 h < 23.5 h), so its re-pass waited a day;
  // fails_when=a daily source whose last success started late in the previous slot is not due at the next tick, a
  // run from this slot is started again, or a run still running gets a second run on the same cursor.
  it('the daily tick plans a daily source whose last success started in an earlier slot, once per slot', async () => {
    const id = 'github-repo-advisories';
    const daily = async (at: Date) => (await dueSources(E, DAILY_CRON, at)).map((d) => d.source.id);
    const tick = new Date('2026-12-19T14:45:00Z');
    const cursor = { kind: 'version' as const, value: '{"v":2,"at":0,"r":{}}' };
    await seedCursor(id, cursor);
    await seedRun('d1', id, new Date('2026-12-18T14:45:01Z'), 'ok', {
      error:
        'github-deferred: the GitHub hourly cap is reached (4000); continues on the next run (after 97 steps)',
    });
    await seedRun('d2', id, new Date('2026-12-18T19:20:00Z'), 'ok', {
      finishedAt: new Date('2026-12-18T19:31:49Z'),
    });
    const due = await dueSources(E, DAILY_CRON, tick);
    expect(due.map((d) => d.source.id)).toContain(id);
    expect(due.find((d) => d.source.id === id)?.from).toEqual(cursor);
    // While that run is going, a retried tick does not start a second run on its cursor.
    await seedRun('d3', id, new Date('2026-12-19T14:45:02Z'), 'running');
    expect(await daily(new Date('2026-12-19T15:00:00Z'))).not.toContain(id);
    // Once it succeeds (14:46), the same slot does not run it again; the next day's tick does.
    await seedRun('d4', id, new Date('2026-12-19T14:46:00Z'), 'ok', {
      finishedAt: new Date('2026-12-19T15:10:00Z'),
    });
    await E.DB_CONTROL.prepare("DELETE FROM runs WHERE id = 'd3'").run();
    expect(await daily(new Date('2026-12-19T15:00:00Z'))).not.toContain(id);
    expect(await daily(new Date('2026-12-20T14:45:00Z'))).toContain(id);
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

  // protects=a due source the planner holds back is never silent: before this, a heavy source past the per-tick cap
  // got no run row, so /v1/sources showed its old status and success as if nothing had been tried;
  // fails_when=a held source gets no `deferred` run, a started one gets one, or the held one is not first next tick.
  it('records a deferred run for each due source held back by the first-run heavy cap', async () => {
    const DAILY = '45 14 * * *';
    const { sent, queue } = fakeJobs();
    let n = 0;
    const env = { ...E, JOBS: queue, NOTIFY: { send: async () => {} } } as never;
    await plan({ cron: DAILY, scheduledTime: NOW.getTime() } as ScheduledController, env, {
      newId: () => `id${n++}`,
    });
    const started = new Set(sent.map((m) => m.sourceId));
    const rows = (
      await E.DB_CONTROL.prepare(
        'SELECT source_id, status, started_at, finished_at, error FROM runs ORDER BY source_id',
      ).all<{ source_id: string; status: string; started_at: string; finished_at: string; error: string }>()
    ).results;
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) {
      expect(started.has(r.source_id)).toBe(false);
      expect(r).toMatchObject({
        status: 'deferred',
        started_at: NOW.toISOString(),
        finished_at: NOW.toISOString(),
        error: HELD_REASON,
      });
    }
    const { held } = await planSources(E, DAILY, NOW);
    expect(rows.map((r) => r.source_id)).toEqual(held.map((s) => s.id).sort());

    // The next day the started ones have run (and failed); the held ones go first.
    const next = new Date(NOW.getTime() + 24 * HOUR);
    for (const id of started) await seedRun(`s-${id}`, id, new Date(NOW.getTime() + 60_000), 'failed');
    const again = (await dueSources(E, DAILY, next)).map((d) => d.source.id);
    for (const r of rows) expect(again).toContain(r.source_id);
  });

  it('notifies only on the 3-hourly cron', async () => {
    const { queue } = fakeJobs();
    const notify: unknown[] = [];
    const env = { ...E, JOBS: queue, NOTIFY: { send: async (m: unknown) => notify.push(m) } } as never;
    let n = 0;
    // Unique ids: plan() also writes a `deferred` run row (keyed by id) for each held source.
    await plan({ cron: '0 5 * * 1', scheduledTime: NOW.getTime() } as ScheduledController, env, {
      newId: () => `x${n++}`,
    });
    expect(notify).toHaveLength(0);
  });

  it('sends in chunks of at most 100', async () => {
    const sizes: number[] = [];
    let n = 0;
    const JOBS = { sendBatch: async (m: unknown[]) => void sizes.push(m.length) } as never;
    await plan(
      { cron: CRON, scheduledTime: NOW.getTime() } as ScheduledController,
      { ...E, JOBS, NOTIFY: { send: async () => {} } } as never,
      {
        newId: () => `id${n++}`,
      },
    );
    expect(sizes.every((n) => n <= 100)).toBe(true);
  });
});
