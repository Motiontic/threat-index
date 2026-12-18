/** Shared record shapes. Every record names the source it came from. */

export type VulnKind = 'cve' | 'ghsa' | 'osv' | 'mal' | 'euvd' | 'other';

/** A vendor product named by a source record. Text as the source wrote it, cleaned and cut. */
export interface ProductRef {
  vendor: string; // at most 120 characters
  product: string; // at most 120 characters
  via: 'cna' | 'adp' | 'cpe' | 'kev' | 'csaf';
  cpe?: string; // the first five CPE 2.3 fields only: 'cpe:2.3:<part>:<vendor>:<product>'
  versions?: ProductVersions;
}
export interface ProductVersions {
  defaultStatus?: 'affected' | 'unaffected' | 'unknown';
  statements: ProductVersion[]; // at most 50
}
export interface ProductVersion {
  status: 'affected' | 'unaffected' | 'unknown';
  version?: string; // an exact version, or the lower bound when an upper bound is set; at most 64 chars
  lowerExcluded?: boolean; // `version` is an excluded lower bound (NVD versionStartExcluding)
  lessThan?: string; // at most 64 chars; '*' means no upper bound
  lessThanOrEqual?: string; // at most 64 chars
  versionType?: string; // as the source wrote it: semver, custom, rpm, maven, ...
  hasChanges?: boolean; // the source lists status changes inside this range
}

export interface VulnRecord {
  key: string; // CVE ID, or the source ID when there is no CVE
  kind: VulnKind;
  title: string;
  summary: string; // <= 300 chars; long text lives in R2 docs/
  published?: string; // ISO date
  modified: string; // ISO timestamp, used for "newer wins" upserts
  cvss?: number;
  cvssVersion?: string;
  cvssSource?: string; // who gave the score (CNA, NVD, vendor…)
  cwe: string[];
  aliases: string[];
  source: string;
  /** Vendor products the record names, at most MAX_PRODUCTS_PER_RECORD (tools.ts). No parser fills it yet. */
  products?: ProductRef[];
}

export type RangeType = 'SEMVER' | 'ECOSYSTEM' | 'EXACT';

export interface Affected {
  ecosystem: string; // as the source wrote it: PyPI, npm, Debian:12, or a vendor name
  name: string;
  introduced?: string;
  fixed?: string;
  range?: string; // display text, meaning unchanged
  /**
   * Set only for registry packages: OSV entries, and CVE List entries with a known collectionURL and a
   * packageName. Unset means a vendor product. It is shown, but never package-matched.
   */
  rangeType?: RangeType;
  lastAffected?: string;
  /** EXACT only: every listed version, at most 1,000. */
  versions?: string[];
}

export interface AdvisoryRecord {
  source: string;
  sourceId: string;
  vulnKey: string | null;
  status: 'active' | 'withdrawn' | 'rejected';
  published?: string;
  modified: string;
  url?: string;
  affected?: Affected[];
  summary?: string; // plain text, whitespace collapsed, at most 300 characters
  severity?: string; // the source's label ("HIGH", "MODERATE") or a CVSS base score ("9.8")
  /** True only when fix versions come from the ecosystem's own database or a reviewed advisory. */
  reviewed?: boolean;
  /** True when the record marks the package as malicious: CWE-506, a MAL- id, or the OpenSSF source. */
  malicious?: boolean;
  /** Vendor products the record names, at most MAX_PRODUCTS_PER_RECORD (tools.ts). No parser fills it yet. */
  products?: ProductRef[];
  /** Fix commits and PRs the record names (parsers/src/fixes.ts), at most 50. Absent when none. */
  fixes?: FixRef[];
  /**
   * Only with `fixes` and a null `vulnKey`: the one CVE the record links to on nvd.nist.gov, cve.org or cve.mitre.org
   * (SPEC fix-sources-cve, defect 4). Its fix rows are keyed by this CVE so they join the CVE's other fix rows; the
   * record itself stays its own vulnerability.
   */
  fixVulnKey?: string;
  /**
   * Only with `fixes`: how many distinct CVE ids the record names as its id, aliases or upstream ids (SPEC
   * fix-sources-cve, guard (a) for advisory gold).
   */
  cveCount?: number;
}

/** Where a fix link came from, strongest first: an OSV GIT range, a FIX reference, a WEB reference, any other. */
export type FixKind = 'git_range' | 'ref_fix' | 'ref_web' | 'ref_other' | 'pr';
export const FIX_KINDS: readonly FixKind[] = ['git_range', 'ref_fix', 'ref_web', 'ref_other', 'pr'];

export interface FixRef {
  /** Canonical https repository URL (parsers/src/fixes.ts normaliseRepo). */
  repo: string;
  /** Lower-case hex, 7–40 characters. Absent for a PR. */
  sha?: string;
  /** PR or merge-request number. Absent for a commit. */
  pr?: number;
  kind: FixKind;
}

/** Kept separate on purpose: never merge these into one "exploited" flag. */
export type SignalKind = 'exploited_wild' | 'public_exploit' | 'detection' | 'poc' | 'ransomware';

export interface SignalRecord {
  vulnKey: string;
  kind: SignalKind;
  source: string;
  ref: string; // e.g. KEV entry, EDB-ID, module path, template ID
  firstSeen: string;
  evidenceDate?: string;
  url?: string;
  /** Vendor products the record names, at most MAX_PRODUCTS_PER_RECORD (tools.ts). No parser fills it yet. */
  products?: ProductRef[];
}

export type CountUnit = 'state_residents' | 'individuals' | 'accounts' | 'not_stated' | 'claim';

export interface NoticeRecord {
  source: string;
  noticeId: string;
  rawName: string;
  companyKey?: string;
  occurredFrom?: string;
  occurredTo?: string;
  discovered?: string;
  notified?: string;
  count?: number;
  countUnit: CountUnit; // counts in different units are never added together
  jurisdiction?: string;
  dataTypes?: string[];
  url?: string;
}

export interface IncidentRecord {
  source: string;
  incidentId: string;
  kind: 'ai' | 'cyber_op' | 'cyber_event';
  title: string;
  date?: string;
  entities?: string[];
  techniques?: string[];
  url?: string;
}

export interface TechniqueRecord {
  id: string; // T1190, AML.T0051, CWE-306, CAPEC-66, AIR-2.2 (MIT AI Risk)
  /** `airisk`: the MIT AI Risk Repository's domains, subdomains and risks. Not listed by the API yet. */
  framework: 'attack' | 'atlas' | 'cwe' | 'capec' | 'airisk';
  name: string;
  parent?: string;
  summary?: string;
}

export interface Cursor {
  kind: 'commit' | 'timestamp' | 'etag' | 'version';
  value: string;
  etag?: string;
}

export interface Receipt {
  source: string;
  runId: string;
  fetchedAt: string;
  contentType: string;
  body: ArrayBuffer | string;
}

export interface ParseResult<T> {
  records: T[];
  /** Fields we did not expect. Reported by the watchdog, never a crash. */
  unknownFields: string[];
  /** Rows the parser dropped on purpose (no usable id, deprecated, over a cap). Logged, never a failure. */
  skipped?: number;
}

/**
 * CISA's ADP container (Vulnrichment) for one CVE: one `vulnrichment` row, written for every CVE, hot or cold.
 * SSVC values are lower case and only from the known sets in `@ti/core/ssvc`.
 */
export interface VulnrichmentRecord {
  vulnKey: string; // CVE ID
  source: string; // 'cisa-vulnrichment'
  adpUpdated: string; // ISO; the CISA-ADP container's providerMetadata.dateUpdated
  exploitation?: string;
  automatable?: string;
  technicalImpact?: string;
  ssvcVersion?: string;
  ssvcAt?: string; // ISO; the SSVC decision's timestamp
  kevAdded?: string; // YYYY-MM-DD; the ADP `kev` metric's dateAdded
  cvss?: number;
  cvssVersion?: string;
  cvssVector?: string;
  cwe: string[];
}

/**
 * One vendor product from NVD's CPE dictionary, folded from its CPE names: one `cpe_products` row (ti_advisories)
 * per `cpe:<part>:<vendor>:<product>` name key, hot or cold. The product-data change reads it for display names
 * and renames.
 */
export interface CpeProductRecord {
  source: string; // 'cpe-dictionary'
  cpeKey: string; // `cpeNameKey` of the CPE name: 'cpe:a:apache:log4j'
  name: string; // the product's English title with the version removed, at most 120 characters
  vendor: string; // the CPE vendor field, unescaped, as NVD wrote it
  product: string; // the CPE product field, unescaped, as NVD wrote it
  /** `cpeNameKey` of the name NIST deprecated this one for, only when that is another product. */
  renamedTo?: string;
  modified: string; // ISO; the CPE name's lastModified
}

/** Anything a parser can emit. Each record names the source it came from. */
export type ParsedRecord =
  | VulnRecord
  | VulnrichmentRecord
  | CpeProductRecord
  | AdvisoryRecord
  | SignalRecord
  | NoticeRecord
  | IncidentRecord
  | TechniqueRecord;

/** A credential a source's pattern may use. The collector fills these from its optional secrets. */
export type CredentialName = 'github' | 'nvd';
