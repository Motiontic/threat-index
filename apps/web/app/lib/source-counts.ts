import type { SourceStatus } from '@ti/core/api';
import { healthCounts, type SourceHealthState } from '@ti/core/source-health';

export interface SourceCounts {
  total: number;
  live: number;
  /** Synced, but no page shows the data yet: not counted live. */
  stored: number;
  behind: number;
  failing: number;
  paused: number;
  coming: number;
}

/**
 * Counts from each source's live health (computed by the API from runs and jobs), for public copy. Null when the
 * API gave no health (an older API): then copy names no number rather than a hard-coded one.
 */
export function sourceCounts(sources: readonly SourceStatus[]): SourceCounts | null {
  if (sources.length === 0 || sources.some((s) => s.health === undefined)) return null;
  return healthCounts(sources.map((s) => s.health as SourceHealthState));
}

/** "28 live public sources, 18 more coming". Third person, no superlatives. */
export function liveSourcesText(c: SourceCounts): string {
  const live = `${c.live} live public source${c.live === 1 ? '' : 's'}`;
  return c.coming > 0 ? `${live}, ${c.coming} more coming` : live;
}
