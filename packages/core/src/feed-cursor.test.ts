import { describe, expect, it } from 'vitest';
import { feedBuiltAt } from './feed-cursor';

const NOW = Date.parse('2026-12-18T12:00:00.000Z');

describe('feedBuiltAt', () => {
  it('keeps a recent UTC build time as the cursor', () => {
    expect(feedBuiltAt('2026-12-18T04:50:00.000Z', NOW)).toBe('2026-12-18T04:50:00.000Z');
  });
  it('clamps a build time a little ahead of the clock to now', () => {
    expect(feedBuiltAt('2026-12-18T12:05:00.000Z', NOW)).toBe('2026-12-18T12:00:00.000Z');
  });
  it('refuses a time far in the future, older than 30 days, or not a UTC instant', () => {
    expect(feedBuiltAt('2026-12-18T13:00:00.000Z', NOW)).toBeNull();
    expect(feedBuiltAt('2026-11-01T00:00:00.000Z', NOW)).toBeNull();
    expect(feedBuiltAt('2026-12-17T23:50:00-05:00', NOW)).toBeNull();
    expect(feedBuiltAt('["2026-12-18T04:50:00.000Z","x"]', NOW)).toBeNull();
    expect(feedBuiltAt('', NOW)).toBeNull();
  });
});
