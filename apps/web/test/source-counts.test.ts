import type { SourceStatus } from '@ti/core/api';
import { describe, expect, it } from 'vitest';
import { liveSourcesText, sourceCounts } from '../app/lib/source-counts';

const s = (health?: SourceStatus['health']): SourceStatus => ({
  id: 'x',
  name: 'X',
  gives: '',
  pattern: 'git',
  cadence: '3h',
  licence: 'on',
  display: 'full',
  credit: '',
  ...(health ? { health } : {}),
});

describe('sourceCounts', () => {
  it('counts live, behind, failing and coming (not built + off)', () => {
    const c = sourceCounts([
      s('live'),
      s('live'),
      s('stored'),
      s('behind'),
      s('failing'),
      s('not-built'),
      s('off'),
    ]);
    expect(c).toEqual({ total: 7, live: 2, stored: 1, behind: 1, failing: 1, paused: 0, coming: 2 });
    expect(liveSourcesText(c as NonNullable<typeof c>)).toBe('2 live public sources, 2 more coming');
  });

  it('gives null, not a guess, when any source has no health (older API)', () => {
    expect(sourceCounts([s('live'), s()])).toBeNull();
    expect(sourceCounts([])).toBeNull();
  });

  it('copy is third person and has no superlative', () => {
    const t = liveSourcesText({ total: 1, live: 1, stored: 0, behind: 0, failing: 0, paused: 0, coming: 0 });
    expect(t).toBe('1 live public source');
    expect(t).not.toMatch(/\b(we|our|us|I|best)\b/i);
  });
});
