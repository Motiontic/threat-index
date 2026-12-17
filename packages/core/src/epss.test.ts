import { describe, expect, it } from 'vitest';
import { epssMoved, formatEpss } from './epss';

const v = (epss: number, pct = 0.5, model = 'v2026.06.15') => ({ epss, pct, model });

describe('formatEpss', () => {
  it('shows whole percent at or above 10%, a tenth below', () => {
    expect(formatEpss(0.94434)).toBe('94%');
    expect(formatEpss(0.1)).toBe('10%');
    expect(formatEpss(0.04753)).toBe('4.8%');
    expect(formatEpss(0.00036)).toBe('0.0%');
  });
});

describe('epssMoved', () => {
  it('stores a new CVE', () => expect(epssMoved(undefined, v(0.001))).toBe(true));
  it('ignores moves below the shown precision', () => {
    expect(epssMoved(v(0.04753), v(0.04761))).toBe(false); // 4.8% → 4.8%
    expect(epssMoved(v(0.5012), v(0.5049))).toBe(false); // 50% → 50%
  });
  it('stores a move the page would show', () => {
    expect(epssMoved(v(0.04753), v(0.04851))).toBe(true); // 4.8% → 4.9%
    expect(epssMoved(v(0.094), v(0.1))).toBe(true); // 9.4% → 10%
  });
  it('stores a percentile move of 0.01 or more, despite floating point', () => {
    expect(epssMoved(v(0.2, 0.92), v(0.2, 0.93))).toBe(true);
    expect(epssMoved(v(0.2, 0.92), v(0.2, 0.9299))).toBe(false);
  });
  it('stores a model change', () => expect(epssMoved(v(0.2), v(0.2, 0.5, 'v2027.01.01'))).toBe(true));
  it('compares with the stored value, so slow drift lands once it shows', () => {
    // Day to day each step is 0.0002 (never a shown move from the day before); against the stored 4.81% the
    // third day reaches 4.87%, which shows as 4.9%.
    const stored = v(0.0481);
    expect(epssMoved(stored, v(0.0483))).toBe(false);
    expect(epssMoved(stored, v(0.0484))).toBe(false);
    expect(epssMoved(stored, v(0.0487))).toBe(true);
  });
});
