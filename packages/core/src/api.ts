import type { DisplayMode } from './licence';
import type { SourceHealthState } from './source-health';
import type { FixKind } from './types';

/** Shared JSON shapes for the public API and the web pages. Field names are camelCase. */

export interface Credit {
  sourceId: string;
  name: string;
  text: string;
  url?: string;
}

/** What a visitor may see. Everything else needs a free account. */
export interface EntryPreview {
  key: string; // CVE ID, or the source ID when there is no CVE
  kind: string; // vulns.kind
  title: string;
  summary: string;
  aliases: string[];
  published?: string;
  modified?: string;
  cvss?: number;
  cvssVersion?: string;
  cvssSource?: string; // who scored it: attribution only
  exploited: boolean; // in KEV or another exploited-in-the-wild signal
  kevAdded?: string;
  epss?: number;
  credits: Credit[];
}

export interface EntryAdvisory {
  source: string;
  sourceId: string;
  status: string;
  url?: string;
  published?: string;
  modified?: string;
  display: DisplayMode;
  affected?: { ecosystem: string; name: string; introduced?: string; fixed?: string; range?: string }[];
}
export interface EntrySignal {
  kind: string;
  source: string;
  ref: string;
  firstSeen: string;
  url?: string;
}
export interface EntryChange {
  kind: string;
  old?: string;
  new?: string;
  at: string;
  source?: string;
}

/** One EPSS value and the day FIRST scored it. */
export interface EpssPoint {
  day: string; // YYYY-MM-DD
  score: number;
  percentile: number;
  model: string;
}

/**
 * EPSS (FIRST) for one CVE. MTI stores a new value only when the shown score or the percentile (by 0.01) moves,
 * so `scoreDate` is when the shown value was last set and `asOf` is the newest FIRST file checked against it.
 */
export interface EntryEpss {
  score: number;
  percentile: number;
  model: string;
  scoreDate: string; // YYYY-MM-DD
  asOf?: string; // YYYY-MM-DD
  /** Values in the last EPSS_HISTORY_DAYS days, oldest first, ending with the current one; plus the value before. */
  history: EpssPoint[];
}

/** CISA's ADP container (Vulnrichment): its SSVC decision and its own KEV flag, CVSS and CWE. */
export interface EntrySsvc {
  exploitation?: string; // none | poc | active
  automatable?: string; // no | yes
  technicalImpact?: string; // partial | total
  version?: string;
  decidedAt?: string;
  kevAdded?: string;
  cvss?: number;
  cvssVersion?: string;
  cvssVector?: string;
  cwe: string[];
  /** CISA-ADP providerMetadata.dateUpdated */
  updated: string;
  fetchedAt: string;
}

export const EPSS_HISTORY_DAYS = 90;

export interface EntryFull extends EntryPreview {
  cwe: string[];
  /** Present when MTI holds an EPSS score and the source is shown. */
  epssDetail?: EntryEpss;
  /** Present when CISA has an ADP container for this CVE and the source is shown. */
  ssvc?: EntrySsvc;
  advisories: EntryAdvisory[];
  signals: EntrySignal[];
  changes: EntryChange[];
  /** Fix commits and PRs for this entry: at most 20, high confidence first (SPEC fix-commits). */
  fixCommits: FixItem[];
}

/** One commit or PR that fixed a vulnerability, with the source records that name it. */
export interface FixItem {
  vulnKey: string;
  /** Canonical repository URL (`normaliseRepo`). */
  repo: string;
  sha?: string;
  pr?: number;
  /** Built by MTI from `repo` and the SHA or PR (`fixUrl`), never copied from a source. */
  url: string;
  /** Where the evidence comes from; `confidence` follows this origin's rule (docs/fix-commits.md). */
  origin: 'advisory' | 'cna_git' | 'patch_ref';
  confidence: 'high' | 'medium' | 'low';
  /** gold or silver (docs/fix-commits.md, "Grades"); absent for an ungraded row. Commits only. */
  grade?: 'gold' | 'silver';
  /** Present (true) when only OSS-Fuzz records name the commit, one by bisection: never gold. */
  bisected?: true;
  ecosystems: string[];
  published?: string;
  firstSeen: string;
  /** Only records from sources whose display mode is not hidden. */
  evidence: { source: string; sourceId: string; kind: FixKind }[];
}

/** `GET /v1/fixes`. */
export interface FixesResponse {
  asOf: string;
  items: FixItem[];
  cursor?: string;
  credits: Credit[];
}

export type EntryResponse = { access: 'preview'; entry: EntryPreview } | { access: 'full'; entry: EntryFull };

export interface SearchHit {
  key: string;
  title: string;
  summary: string;
  cvss?: number;
  exploited: boolean;
  published?: string;
}
export interface SearchResponse {
  query: string;
  hits: SearchHit[];
  total: number;
  cursor?: string;
  credits: Credit[];
}

export interface IndexLetterResponse {
  letter: string;
  items: { key: string; title: string }[];
  cursor?: string;
}

export interface SourceStatus {
  id: string;
  name: string;
  gives: string;
  pattern: string;
  cadence: string;
  licence: 'on' | 'ask' | 'wait' | 'link';
  display: DisplayMode;
  credit: string;
  /** Latest successful sync: a run that ended ok/unchanged, or a completed E2B load job (source-health.ts). */
  lastSuccess?: string;
  lastRunStatus?: string;
  /** live, stored, behind, failing, not-built, off or paused (source-health.ts). */
  health?: SourceHealthState;
  /** The longest the source may go without a successful sync. */
  freshnessTargetHours?: number;
}
export interface SourcesResponse {
  sources: SourceStatus[];
}

/** `GET /v1/home`: counts per type and the newest items of each kind, in one cached response. */
export type HomeItemType = 'vuln' | 'breach' | 'ai' | 'mal';
export interface HomeItem {
  key: string;
  /** Incidents only: the source id, which with `key` (the incident id) names the record. */
  source?: string;
  title: string;
  type: HomeItemType;
  /** The date that orders the list (ISO). */
  date?: string;
  /** The one thing that makes the item notable, for example "CISA KEV 22 Nov" or "CVSS 9.8". */
  signal?: string;
}
export interface HomeChange {
  key: string;
  title?: string;
  /** `signals.changes.kind` (newly_exploited, public_exploit, ...) or `signal:<kind>` when from a signal. */
  kind: string;
  at: string;
  source?: string;
  /** What the change links to. */
  type: 'vuln' | 'breach';
}
export interface HomeCounts {
  vulnerabilities: number;
  exploited: number;
  exploits: number;
  breaches: number;
  aiIncidents: number;
  cyberOperations: number;
  maliciousPackages: number;
  techniques: number;
}
export interface HomeLists {
  exploited: HomeItem[];
  vulnerabilities: HomeItem[];
  exploits: HomeItem[];
  breaches: HomeItem[];
  aiIncidents: HomeItem[];
  maliciousPackages: HomeItem[];
}
export interface HomeResponse {
  counts: HomeCounts;
  lists: HomeLists;
  changes: HomeChange[];
}

export interface ApiError {
  error: string;
}
