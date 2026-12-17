import { describe, expect, it } from 'vitest';
import {
  freshnessTargetMs,
  type HealthSource,
  healthCounts,
  healthForAll,
  healthInputs,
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

  it('wait and link sources are off; a KV override wins', () => {
    expect(sourceHealth(src({ licence: 'wait' }), none, NOW).state).toBe('off');
    expect(sourceHealth(src({ licence: 'link' }), none, NOW).state).toBe('off');
    expect(sourceHealth(src({ licence: 'on' }), { ...none, ingestOverride: false }, NOW).state).toBe('off');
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
});

describe('healthInputs and healthForAll', () => {
  it('takes the later of the run and job success, and gives a carried source its carrier health', () => {
    const inputs = healthInputs(
      [{ source_id: 'cve-list', last_success: ago(10), status: 'heavy', error: null, started_at: ago(1) }],
      [{ source_id: 'cve-list', last_success: ago(1), status: 'complete', error: null, created_at: ago(1) }],
    );
    expect(inputs.get('cve-list')?.lastSuccess).toBe(ago(1));
    const out = healthForAll(
      [
        { id: 'cve-list', cadence: '3h', licence: 'on', built: true },
        { id: 'cisa-vulnrichment', cadence: 'with-cve-list', licence: 'on', built: false },
        { id: 'epss', cadence: 'daily', licence: 'ask', built: false },
      ],
      inputs,
      new Map(),
      NOW,
    );
    expect(out.get('cisa-vulnrichment')?.state).toBe('live');
    expect(out.get('cisa-vulnrichment')?.reason).toMatch(/^through cve-list/);
    expect(out.get('epss')?.state).toBe('not-built');
  });

  it('healthCounts: coming = not built + off', () => {
    expect(healthCounts(['live', 'live', 'behind', 'failing', 'not-built', 'off'])).toEqual({
      total: 6,
      live: 2,
      behind: 1,
      failing: 1,
      coming: 2,
    });
  });
});
