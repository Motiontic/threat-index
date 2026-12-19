import { NotImplementedError } from '@ti/core/errors';
import { SOURCE_BY_ID } from '@ti/sources/registry';
import { describe, expect, it } from 'vitest';
import { MAX_STEPS_PER_RUN, parseJobMessage } from '../src/env';
import { describeError, isPermanent, PermanentError } from '../src/errors';
import { CADENCE_MS, DAILY_CRON, dailySlotStart, isDue, isHeavySource } from '../src/planner';

const RUN = '01KAH0000000000000000000AB';
const ok = { sourceId: 'osv', runId: RUN, step: 0, from: null };

describe('parseJobMessage', () => {
  it('accepts current messages', () => {
    expect(parseJobMessage(ok)).toEqual(ok);
    const from = { kind: 'commit', value: 'abc', etag: 'e' };
    expect(parseJobMessage({ ...ok, step: MAX_STEPS_PER_RUN, from })).toEqual({ ...ok, step: 500, from });
  });
  it('rejects old-format and malformed ones', () => {
    expect(parseJobMessage({ sourceId: 'osv', runId: RUN, step: 0 })).toBeNull(); // no `from`
    expect(parseJobMessage({ sourceId: 'osv', runId: 'mqlk3ab', step: 0, from: null })).toBeNull(); // old run id
    expect(parseJobMessage({ ...ok, step: 501 })).toBeNull();
    expect(parseJobMessage({ ...ok, step: -1 })).toBeNull();
    expect(parseJobMessage({ ...ok, step: 1.5 })).toBeNull();
    expect(parseJobMessage({ ...ok, from: { kind: 'nope', value: 'x' } })).toBeNull();
    expect(parseJobMessage({ ...ok, from: { kind: 'commit' } })).toBeNull();
    expect(parseJobMessage({ ...ok, sourceId: '' })).toBeNull();
    expect(parseJobMessage(null)).toBeNull();
    expect(parseJobMessage('x')).toBeNull();
    expect(parseJobMessage([])).toBeNull();
  });
});

describe('isDue', () => {
  const at = new Date('2026-11-23T12:00:00Z');
  const ago = (ms: number) => new Date(at.getTime() - ms);
  it('uses the cadence less 30 minutes of slack', () => {
    expect(isDue('3h', null, at)).toBe(true);
    expect(isDue('3h', ago(3_600_000), at)).toBe(false);
    expect(isDue('3h', ago(CADENCE_MS['3h'] - 30 * 60_000), at)).toBe(true);
    expect(isDue('3h', ago(CADENCE_MS['3h'] - 31 * 60_000), at)).toBe(false);
    expect(isDue('quarterly', ago(CADENCE_MS.monthly), at)).toBe(false);
  });
  // protects=a daily source is due on the next daily tick when its last success started late in the previous slot
  // (github-repo-advisories, 18 Dec 2026: continue run started 19:20 UTC, skipped at 19 Dec 14:45 with ~19.4 h
  // passed); fails_when=a daily source whose run starts after ~15:15 UTC runs every other day.
  it('a daily source is due at the next 14:45 tick whenever its last success started in an earlier daily slot', () => {
    expect(DAILY_CRON).toBe('45 14 * * *');
    const tick = new Date('2026-12-19T14:45:00Z');
    // started 18 Dec 19:20 (the continue run that finished 19:31:49): 19.4 h before the tick, an earlier slot
    expect(isDue('daily', new Date('2026-12-18T19:20:00Z'), tick)).toBe(true);
    expect(isDue('daily', new Date('2026-12-18T19:31:49Z'), tick)).toBe(true);
    // a continue run that started 14:20 the same morning is still in 18 Dec's slot
    expect(isDue('daily', new Date('2026-12-19T14:20:00Z'), tick)).toBe(true);
    // the run started by this tick (success 14:46) is not due again in the same slot: a retried tick, or 15:15
    const ran = new Date('2026-12-19T14:46:00Z');
    expect(isDue('daily', ran, new Date('2026-12-19T14:45:30Z'))).toBe(false);
    expect(isDue('daily', ran, new Date('2026-12-19T15:15:00Z'))).toBe(false);
    expect(isDue('daily', ran, new Date('2026-12-20T09:00:00Z'))).toBe(false);
    // ... and is due at the next day's tick (23 h 59 min later), or a tick that fires a little early
    expect(isDue('daily', ran, new Date('2026-12-20T14:45:00Z'))).toBe(true);
    expect(isDue('daily', ran, new Date('2026-12-20T14:30:00Z'))).toBe(true);
    // a 3-hourly source keeps the plain cadence rule
    expect(isDue('3h', new Date('2026-12-19T12:40:00Z'), new Date('2026-12-19T15:00:00Z'))).toBe(false);
    expect(isDue('with-cve-list', new Date('2026-12-19T12:40:00Z'), new Date('2026-12-19T15:00:00Z'))).toBe(
      false,
    );
    // slower cadences sharing the weekly cron are not daily slots
    expect(isDue('weekly', new Date('2026-12-14T19:00:00Z'), new Date('2026-12-21T05:00:00Z'))).toBe(false);
  });
  it('dailySlotStart is the latest 14:45 UTC at or before the time', () => {
    const at = (iso: string) => new Date(dailySlotStart(Date.parse(iso))).toISOString();
    expect(at('2026-12-19T14:45:00Z')).toBe('2026-12-19T14:45:00.000Z');
    expect(at('2026-12-19T14:44:59Z')).toBe('2026-12-18T14:45:00.000Z');
    expect(at('2026-12-19T03:00:00Z')).toBe('2026-12-18T14:45:00.000Z');
    expect(at('2026-12-18T19:31:49Z')).toBe('2026-12-18T14:45:00.000Z');
  });
  it('has the specified cadences', () => {
    expect(CADENCE_MS['with-cve-list']).toBe(CADENCE_MS['3h']);
    expect(CADENCE_MS.daily).toBe(86_400_000);
    expect(CADENCE_MS.weekly).toBe(7 * 86_400_000);
    expect(CADENCE_MS.monthly).toBe(30 * 86_400_000);
    expect(CADENCE_MS.quarterly).toBe(91 * 86_400_000);
  });
});

describe('errors', () => {
  it('knows which errors are permanent', () => {
    expect(isPermanent(new PermanentError('x'))).toBe(true);
    expect(isPermanent(new NotImplementedError('x'))).toBe(true);
    expect(isPermanent(Object.assign(new Error('x'), { name: 'ZodError' }))).toBe(true);
    expect(isPermanent(new Error('x'))).toBe(false);
    expect(isPermanent('x')).toBe(false);
  });
  it('describeError strips query strings and caps length', () => {
    expect(describeError(new Error('GET https://a.example/p?key=S&b=1 failed'))).toBe(
      'Error: GET https://a.example/p failed',
    );
    expect(describeError(new Error('x'.repeat(900))).length).toBe(500);
  });
});

describe('isHeavySource', () => {
  it('counts a since source with a firstLoad feed, so its first run is held to the per-tick limit', () => {
    const get = (id: string) => SOURCE_BY_ID.get(id) as NonNullable<ReturnType<typeof SOURCE_BY_ID.get>>;
    expect(isHeavySource(get('cpe-dictionary'))).toBe(true);
    expect(isHeavySource(get('mit-ai-risk'))).toBe(true);
    expect(isHeavySource(get('nvd'))).toBe(false);
  });
});
