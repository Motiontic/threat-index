import { isCve, normaliseId } from '@ti/core/ids';
import type { InboxRow } from '@ti/core/inbox';
import { SSVC_VALUES } from '@ti/core/ssvc';
import type { VulnrichmentRecord } from '@ti/core/types';
import { isoDate } from '../clean';

/** The `vulnrichment` columns, in migration order (vulns 0004). */
export const VULNRICHMENT_COLUMNS: readonly string[] = [
  'key',
  'exploitation',
  'automatable',
  'technical_impact',
  'ssvc_version',
  'ssvc_at',
  'kev_added',
  'cvss',
  'cvss_version',
  'cvss_vector',
  'cwe',
  'modified',
  'fetched_at',
];
export const VULNRICHMENT_KEY: readonly string[] = ['key'];

const CWE = /^CWE-\d{1,7}$/;
const VERSION = /^[0-9][0-9.]{0,15}$/;
const VECTOR = /^[A-Za-z0-9:/.]{1,250}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

const pick = (allowed: readonly string[], v: unknown): string | null =>
  typeof v === 'string' && allowed.includes(v) ? v : null;

/**
 * One `vulnrichment` row per CVE, hot or cold: the newest record wins within a call, and the writer's `newer`
 * rule on `modified` (the ADP dateUpdated) decides against the stored row. Every column is written, so a
 * decision CISA removes becomes NULL. Values outside the known sets are dropped, never stored.
 */
export function vulnrichmentRows(records: readonly VulnrichmentRecord[], fetchedAt: string): InboxRow[] {
  const newest = new Map<string, { r: VulnrichmentRecord; modified: string }>();
  for (const r of records) {
    const key = typeof r.vulnKey === 'string' ? normaliseId(r.vulnKey) : '';
    const modified = isoDate(r.adpUpdated);
    if (!isCve(key) || !modified) continue;
    const have = newest.get(key);
    if (!have || modified >= have.modified) newest.set(key, { r, modified });
  }
  return [...newest.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, { r, modified }]) => ({
      table: 'vulnrichment',
      op: 'upsert',
      row: {
        key,
        exploitation: pick(SSVC_VALUES.exploitation, r.exploitation),
        automatable: pick(SSVC_VALUES.automatable, r.automatable),
        technical_impact: pick(SSVC_VALUES.technicalImpact, r.technicalImpact),
        ssvc_version: typeof r.ssvcVersion === 'string' && VERSION.test(r.ssvcVersion) ? r.ssvcVersion : null,
        ssvc_at: isoDate(r.ssvcAt),
        kev_added: typeof r.kevAdded === 'string' && DAY.test(r.kevAdded) ? r.kevAdded : null,
        cvss:
          typeof r.cvss === 'number' && Number.isFinite(r.cvss) && r.cvss >= 0 && r.cvss <= 10
            ? r.cvss
            : null,
        cvss_version: typeof r.cvssVersion === 'string' && VERSION.test(r.cvssVersion) ? r.cvssVersion : null,
        cvss_vector: typeof r.cvssVector === 'string' && VECTOR.test(r.cvssVector) ? r.cvssVector : null,
        cwe: JSON.stringify(
          [
            ...new Set(
              (Array.isArray(r.cwe) ? r.cwe : []).filter((c) => typeof c === 'string' && CWE.test(c)),
            ),
          ].sort(),
        ),
        modified,
        fetched_at: fetchedAt,
      },
    }));
}
