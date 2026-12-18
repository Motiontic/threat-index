import { describe, expect, it } from 'vitest';
import {
  freshnessTargetMs,
  type HealthSource,
  healthCounts,
  healthForAll,
  healthInputs,
  healthSourceOf,
  sourceHealth,
} from './source-health';

const NOW = new Date('2026-12-17T07:00:00Z');
const H = 3_600_000;
const ago = (h: number) => new Date(NOW.getTime() - h * H).toISOString();
const src = (over: Partial<HealthSource> = {}): HealthSource => ({
  id: 'x',
  cadence: '3h',
  licence: 'on',
  built: true,
  ...over,
});
const none = { lastSuccess: null, lastRun: null, lastJob: null };

describe('freshnessTargetMs', () => {
  it('is 6 h for 3-hourly sources and two cycles otherwise', () => {
    expect(freshnessTargetMs({ id: 'osv', cadence: '3h' })).toBe(6 * H);
    expect(freshnessTargetMs({ id: 'cisa-vulnrichment', cadence: 'with-cve-list' })).toBe(6 * H);
    expect(freshnessTargetMs({ id: 'jvn', cadence: 'daily' })).toBe(48 * H);
    expect(freshnessTargetMs({ id: 'cwe', cadence: 'weekly' })).toBe(14 * 24 * H);
  });
});

describe('sourceHealth', () => {
  it('a source with no pull config is not built, never "On"', () => {
    expect(sourceHealth(src({ built: false }), none, NOW).state).toBe('not-built');
  });

  it('wait and link sources are off; an operator override on an allowed licence is paused', () => {
    expect(sourceHealth(src({ licence: 'wait' }), none, NOW).state).toBe('off');
    expect(sourceHealth(src({ licence: 'link' }), none, NOW).state).toBe('off');
    expect(sourceHealth(src({ licence: 'on' }), { ...none, ingestOverride: false }, NOW).state).toBe(
      'paused',
    );
  });

  it('a heavy run whose job completed counts as a sync (nuclei in production)', () => {
    const h = sourceHealth(
      src(),
      {
        lastSuccess: ago(2),
        lastRun: { status: 'heavy', error: null, startedAt: ago(2.1) },
        lastJob: { status: 'complete', error: null, createdAt: ago(2.05) },
      },
      NOW,
    );
    expect(h).toMatchObject({ state: 'live', lagMs: 2 * H });
  });

  it('a heavy run whose job failed is failing (Ubuntu on staging)', () => {
    const h = sourceHealth(
      src(),
      {
        lastSuccess: ago(500),
        lastRun: { status: 'heavy', error: null, startedAt: ago(1) },
        lastJob: { status: 'failed', error: 'Maximum call stack size exceeded', createdAt: ago(0.9) },
      },
      NOW,
    );
    expect(h.state).toBe('failing');
    expect(h.reason).toContain('Maximum call stack');
  });

  it('a failed last run is failing even with an older success', () => {
    const h = sourceHealth(
      src(),
      {
        lastSuccess: ago(1),
        lastRun: { status: 'failed', error: 'osv: missing or unsafe id', startedAt: ago(0.5) },
        lastJob: null,
      },
      NOW,
    );
    expect(h.state).toBe('failing');
  });

  it('past its target is behind; within it is live; never synced is behind', () => {
    const ok = { status: 'ok', error: null, startedAt: ago(7) };
    expect(sourceHealth(src(), { ...none, lastSuccess: ago(7), lastRun: ok }, NOW).state).toBe('behind');
    expect(sourceHealth(src(), { ...none, lastSuccess: ago(5), lastRun: ok }, NOW).state).toBe('live');
    expect(sourceHealth(src(), none, NOW)).toMatchObject({ state: 'behind', lagMs: null });
  });

  // protects=18 Dec 2026: vcdb went stale with nothing saying why; fails_when=a behind source whose latest run was
  // deferred does not say so, or a deferred run reads as failing.
  it('a behind source whose latest run was deferred says so, and is not failing', () => {
    const deferred = {
      status: 'deferred',
      error: 'github-deferred: the GitHub hourly cap is reached',
      startedAt: ago(1),
    };
    const h = sourceHealth(src(), { ...none, lastSuccess: ago(7), lastRun: deferred }, NOW);
    expect(h.state).toBe('behind');
    expect(h.reason).toContain('latest run deferred: github-deferred');
    expect(sourceHealth(src(), { ...none, lastRun: deferred }, NOW).reason).toContain('latest run deferred');
  });
});

describe('healthInputs and healthForAll', () => {
  // protects=the 17 Dec 2026 staging gap: Vulnrichment showed "failing" because a stale CARRIED_BY entry gave it CVE
  // List's state; since #89 it has its own pull and jobs, so its own completed load decides;
  // fails_when=a source takes another source's health, or the later of run and job success is not used;
  // no_claim=what /v1/sources renders (apps/api tests).
  it('takes the later of the run and job success; each source has its own health', () => {
    const inputs = healthInputs(
      [
        {
          source_id: 'cve-list',
          last_success: ago(10),
          status: 'failed',
          error: 'github-budget',
          started_at: ago(0.5),
        },
      ],
      [
        { source_id: 'cve-list', last_success: ago(1), status: 'complete', error: null, created_at: ago(1) },
        {
          source_id: 'cisa-vulnrichment',
          last_success: ago(0.7),
          status: 'complete',
          error: null,
          created_at: ago(1),
        },
      ],
    );
    expect(inputs.get('cve-list')?.lastSuccess).toBe(ago(1));
    const out = healthForAll(
      [
        { id: 'cve-list', cadence: '3h', licence: 'on', built: true },
        { id: 'cisa-vulnrichment', cadence: 'with-cve-list', licence: 'on', built: true },
        { id: 'epss', cadence: 'daily', licence: 'ask', built: false },
      ],
      inputs,
      new Map(),
      NOW,
    );
    expect(out.get('cve-list')?.state).toBe('failing');
    expect(out.get('cisa-vulnrichment')).toMatchObject({ state: 'live', lastSuccess: ago(0.7) });
    expect(out.get('cisa-vulnrichment')?.reason).not.toMatch(/cve-list/);
    expect(out.get('epss')?.state).toBe('not-built');
  });

  it('healthCounts: coming = not built + off; paused and stored are neither live nor coming', () => {
    expect(
      healthCounts(['live', 'live', 'stored', 'behind', 'failing', 'not-built', 'off', 'paused']),
    ).toEqual({
      total: 8,
      live: 2,
      stored: 1,
      behind: 1,
      failing: 1,
      paused: 1,
      coming: 2,
    });
  });

  // protects=the homepage live count (#97 review): CPE dictionary and MIT AI Risk store rows no page shows yet;
  // fails_when=a storedOnly source synced within its target is called live, or a stored-only source that is
  // behind or failing hides that behind `stored`.
  it('a source whose data no page shows is stored, not live, and still behind or failing when it is', () => {
    const okRun = { status: 'ok', error: null, startedAt: ago(1) };
    const stored = { ...src(), storedOnly: true };
    const h = sourceHealth(stored, { lastSuccess: ago(1), lastRun: okRun, lastJob: null }, NOW);
    expect(h.state).toBe('stored');
    expect(h.reason).toMatch(/no page shows it/);
    expect(sourceHealth(stored, { lastSuccess: ago(30), lastRun: okRun, lastJob: null }, NOW).state).toBe(
      'behind',
    );
    const failed = { status: 'failed', error: 'boom', startedAt: ago(1) };
    expect(sourceHealth(stored, { lastSuccess: ago(2), lastRun: failed, lastJob: null }, NOW).state).toBe(
      'failing',
    );
    // healthSourceOf carries the registry's storedOnly (the registry side: packages/parsers/test/sources-ai-events.test.ts).
    expect(
      healthSourceOf({ id: 'y', cadence: 'daily', licence: 'on', pull: {}, storedOnly: 'why' }).storedOnly,
    ).toBe(true);
    expect(healthSourceOf({ id: 'x', cadence: 'daily', licence: 'on', pull: {} }).storedOnly).toBeUndefined();
  });

  it('the newer of the run and job decides, whatever the run status', () => {
    const okRun = { status: 'ok', error: null, startedAt: ago(1) };
    const failedJob = { status: 'failed', error: 'boom', createdAt: ago(0.5) };
    // A job started after an ok run (an ops first load) that failed: failing.
    expect(sourceHealth(src(), { lastSuccess: ago(1), lastRun: okRun, lastJob: failedJob }, NOW).state).toBe(
      'failing',
    );
    // A failed job followed by a newer ok run: the run decides.
    const oldJob = { ...failedJob, createdAt: ago(2) };
    expect(sourceHealth(src(), { lastSuccess: ago(1), lastRun: okRun, lastJob: oldJob }, NOW).state).toBe(
      'live',
    );
    // A failed run followed by a newer running job with no success yet: behind, first load in progress.
    const failedRun = { status: 'failed', error: 'x', startedAt: ago(2) };
    const running = { status: 'running', error: null, createdAt: ago(1) };
    const h = sourceHealth(src(), { lastSuccess: null, lastRun: failedRun, lastJob: running }, NOW);
    expect(h.state).toBe('behind');
    expect(h.reason).toBe('first load in progress');
  });
});

describe('healthSourceOf', () => {
  it('counts a source loaded only by its own daily job (EPSS) as built', () => {
    const base = { id: 'epss', cadence: 'daily' as const, licence: 'on' as const };
    expect(healthSourceOf({ ...base, loadedBy: 'daily-job' }).built).toBe(true);
    expect(healthSourceOf({ ...base, pull: { url: 'https://example.test/' } }).built).toBe(true);
    expect(healthSourceOf(base).built).toBe(false);
    // A completed daily job keeps it live.
    const h = healthForAll(
      [healthSourceOf({ ...base, loadedBy: 'daily-job' })],
      healthInputs(
        [],
        [{ source_id: 'epss', last_success: ago(5), status: 'complete', error: null, created_at: ago(6) }],
      ),
      new Map(),
      NOW,
    );
    expect(h.get('epss')?.state).toBe('live');
  });
});
