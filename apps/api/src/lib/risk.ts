import { type EntryEpss, type EntrySsvc, EPSS_HISTORY_DAYS, type EpssPoint } from '@ti/core/api';
import { parseStringArray } from './preview';

/** SPEC epss-vulnrichment, part E: the EPSS and Vulnrichment rows behind one entry, read in one batch. */

export interface EpssRow {
  key: string;
  epss: number;
  pct: number;
  model: string;
  modified: string;
  fetched_at: string;
}
export interface EpssHistoryRow {
  day: string;
  epss: number;
  pct: number;
  model: string;
}
export interface VulnrichmentRow {
  key: string;
  exploitation: string | null;
  automatable: string | null;
  technical_impact: string | null;
  ssvc_version: string | null;
  ssvc_at: string | null;
  kev_added: string | null;
  cvss: number | null;
  cvss_version: string | null;
  cvss_vector: string | null;
  cwe: string | null;
  modified: string;
  fetched_at: string;
}

export interface RiskRows {
  epss: EpssRow | null;
  history: EpssHistoryRow[];
  asOf: string | null;
  adp: VulnrichmentRow | null;
}

/** History rows read per entry: enough for EPSS_HISTORY_DAYS at the measured churn, plus the one before. */
const HISTORY_LIMIT = 60;

export async function readRisk(db: D1Database, key: string): Promise<RiskRows> {
  const [e, h, d, v] = await db.batch([
    db.prepare('SELECT key, epss, pct, model, modified, fetched_at FROM epss WHERE key = ?1').bind(key),
    db
      .prepare(
        `SELECT day, epss, pct, model FROM epss_history WHERE key = ?1 ORDER BY day DESC LIMIT ${HISTORY_LIMIT}`,
      )
      .bind(key),
    db.prepare('SELECT day FROM epss_days ORDER BY day DESC LIMIT 1'),
    db.prepare('SELECT * FROM vulnrichment WHERE key = ?1').bind(key),
  ]);
  return {
    epss: ((e?.results ?? [])[0] as EpssRow | undefined) ?? null,
    history: (h?.results ?? []) as EpssHistoryRow[],
    asOf: (((d?.results ?? [])[0] as { day: string } | undefined)?.day ?? null) || null,
    adp: ((v?.results ?? [])[0] as VulnrichmentRow | undefined) ?? null,
  };
}

const DAY_MS = 86_400_000;

/** The current value and the recent history, oldest first. `now` sets the window. Pure. */
export function toEntryEpss(rows: RiskRows, now: Date): EntryEpss | undefined {
  const e = rows.epss;
  if (!e) return undefined;
  const scoreDate = e.modified.slice(0, 10);
  const current: EpssPoint = { day: scoreDate, score: e.epss, percentile: e.pct, model: e.model };
  const cutoff = new Date(now.getTime() - EPSS_HISTORY_DAYS * DAY_MS).toISOString().slice(0, 10);
  const older = rows.history
    .filter((r) => r.day < scoreDate)
    .sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0))
    .map((r): EpssPoint => ({ day: r.day, score: r.epss, percentile: r.pct, model: r.model }));
  const inWindow = older.filter((p) => p.day >= cutoff);
  const before = older.filter((p) => p.day < cutoff).at(-1);
  const out: EntryEpss = {
    score: e.epss,
    percentile: e.pct,
    model: e.model,
    scoreDate,
    history: [...(before ? [before] : []), ...inWindow, current],
  };
  // The newest file checked never predates the stored value. The loader writes a run's chunks independently, so
  // for a short time after a run the day row can be in before this CVE's new value: "as of" is then up to one
  // run ahead (accepted; PROOF Risk).
  if (rows.asOf) out.asOf = rows.asOf > scoreDate ? rows.asOf : scoreDate;
  return out;
}

export function toEntrySsvc(row: VulnrichmentRow | null): EntrySsvc | undefined {
  if (!row) return undefined;
  const out: EntrySsvc = { cwe: parseStringArray(row.cwe), updated: row.modified, fetchedAt: row.fetched_at };
  if (row.exploitation) out.exploitation = row.exploitation;
  if (row.automatable) out.automatable = row.automatable;
  if (row.technical_impact) out.technicalImpact = row.technical_impact;
  if (row.ssvc_version) out.version = row.ssvc_version;
  if (row.ssvc_at) out.decidedAt = row.ssvc_at;
  if (row.kev_added) out.kevAdded = row.kev_added;
  if (row.cvss !== null) out.cvss = row.cvss;
  if (row.cvss_version) out.cvssVersion = row.cvss_version;
  if (row.cvss_vector) out.cvssVector = row.cvss_vector;
  return out;
}
