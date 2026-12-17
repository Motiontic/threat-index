/**
 * EPSS (FIRST): how MTI shows a score, and when a new score counts as a change worth storing (SPEC
 * epss-vulnrichment, part A). The job, the API and the web all use these, so "stored" and "shown" never drift.
 */

/** Percentile moves smaller than this are not stored. */
export const EPSS_PCT_STEP = 0.01;

/** The score as MTI shows it: whole percent at or above 10%, a tenth of a percent below. */
export function formatEpss(score: number): string {
  return `${(score * 100).toFixed(score >= 0.1 ? 0 : 1)}%`;
}

export interface EpssValue {
  epss: number;
  pct: number;
  model: string;
}

/**
 * True when `next` should replace `stored`: no stored value, a different model, a different shown score, or a
 * percentile at least EPSS_PCT_STEP away. Compared with the stored row (not yesterday's file), so slow drift
 * still lands once it adds up to a visible step.
 */
export function epssMoved(stored: EpssValue | undefined, next: EpssValue): boolean {
  if (!stored) return true;
  if (stored.model !== next.model) return true;
  if (formatEpss(stored.epss) !== formatEpss(next.epss)) return true;
  // A small tolerance: 0.93 - 0.92 is 0.010000000000000009 in floating point, and 0.0099999 must not count.
  return Math.abs(stored.pct - next.pct) >= EPSS_PCT_STEP - 1e-9;
}
