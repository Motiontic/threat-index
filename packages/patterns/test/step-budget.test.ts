import type { Cursor } from '@ti/core/types';
import { describe, expect, it } from 'vitest';
import { fetch } from '../src/changelist';
import { PatternError } from '../src/errors';
import { mapUntilTooLarge, STEP_BODY_BUDGET } from '../src/util';
import { sourceWith } from './examples';
import { makeCtx, ranged, reply, route } from './helpers';

const MIB = 1024 * 1024;

describe('mapUntilTooLarge: step body budget', () => {
  it('stops starting requests once the bytes pass the budget, after a whole chunk', async () => {
    const started: number[] = [];
    const out = await mapUntilTooLarge(
      Array.from({ length: 40 }, (_, i) => i),
      async (i) => {
        started.push(i);
        return i;
      },
      () => 2 * MIB,
    );
    // 6 × 2 MiB = 12 MiB passes the 8 MiB budget: the second chunk never starts.
    expect(STEP_BODY_BUDGET).toBe(8 * MIB);
    expect(out).toEqual({ done: [0, 1, 2, 3, 4, 5], big: null });
    expect(started).toHaveLength(6);
  });

  it('always runs the first chunk, so one large item still makes progress', async () => {
    const out = await mapUntilTooLarge(
      [1, 2],
      async (i) => i,
      () => 64 * MIB,
    );
    expect(out.done).toEqual([1, 2]);
  });

  it('still reports the first too-large entry by its index', async () => {
    const out = await mapUntilTooLarge(
      Array.from({ length: 10 }, (_, i) => i),
      async (i) => {
        if (i === 8) throw new PatternError('too big', 'too-large');
        return i;
      },
    );
    expect(out).toEqual({ done: [0, 1, 2, 3, 4, 5, 6, 7], big: 8 });
  });
});

describe('changelist: a step of large documents stays inside the budget (Red Hat, 17 Dec 2026)', () => {
  it('takes the first chunk of 2 MiB items, sets more, and the next step resumes after them', async () => {
    const LIST = 'https://osv-vulnerabilities.storage.googleapis.com/modified_id.csv';
    const ITEMS = /osv-vulnerabilities\.storage\.googleapis\.com\/.+\.json$/;
    const lines = Array.from(
      { length: 20 },
      (_, i) => `2025-05-20T10:${String(59 - i).padStart(2, '0')}:00Z,npm/GHSA-${100 - i}`,
    );
    const cur: Cursor = { kind: 'timestamp', value: JSON.stringify(['2025-05-19T00:00:00Z', 'npm/GHSA-0']) };
    const doc = JSON.stringify({ pad: 'x'.repeat(2 * MIB) });
    const routes = [route(LIST, ranged(`${lines.join('\n')}\n`, { etag: '"v1"' })), route(ITEMS, reply(doc))];
    const source = sourceWith('osv');
    const r1 = await fetch(makeCtx({ source, cursor: cur, routes }).ctx);
    expect(r1.items).toHaveLength(6);
    expect(r1.more).toBe(true);
    expect(r1.items[0]?.id).toBe('npm/GHSA-81');
    const r2 = await fetch(makeCtx({ source, cursor: r1.nextCursor, routes }).ctx);
    expect(r2.items[0]?.id).toBe('npm/GHSA-87');
  });
});
