import type {
  AdvisoryRecord,
  CpeProductRecord,
  IncidentRecord,
  NoticeRecord,
  ParsedRecord,
  SignalRecord,
  TechniqueRecord,
  VulnRecord,
  VulnrichmentRecord,
} from '@ti/core/types';

/**
 * `ParsedRecord` has no tag, and `kind` means something different on three of its shapes, so each guard
 * keys on fields only one shape requires. `recordKind` tries them in this order.
 */
type Loose = Record<string, unknown>;
const has = (r: ParsedRecord, field: string): boolean => (r as unknown as Loose)[field] !== undefined;

export const isCpeProductRecord = (r: ParsedRecord): r is CpeProductRecord => has(r, 'cpeKey');
export const isNoticeRecord = (r: ParsedRecord): r is NoticeRecord => has(r, 'noticeId');
export const isIncidentRecord = (r: ParsedRecord): r is IncidentRecord => has(r, 'incidentId');
export const isAdvisoryRecord = (r: ParsedRecord): r is AdvisoryRecord =>
  has(r, 'sourceId') && has(r, 'status');
export const isTechniqueRecord = (r: ParsedRecord): r is TechniqueRecord =>
  has(r, 'framework') && has(r, 'id');
export const isVulnRecord = (r: ParsedRecord): r is VulnRecord =>
  has(r, 'key') && Array.isArray((r as unknown as Loose).aliases);
export const isVulnrichmentRecord = (r: ParsedRecord): r is VulnrichmentRecord =>
  has(r, 'vulnKey') && has(r, 'adpUpdated');
export const isSignalRecord = (r: ParsedRecord): r is SignalRecord =>
  has(r, 'vulnKey') && has(r, 'ref') && has(r, 'firstSeen');

export type RecordKind =
  | 'vuln'
  | 'advisory'
  | 'signal'
  | 'notice'
  | 'incident'
  | 'technique'
  | 'vulnrichment'
  | 'cpe-product';

export function recordKind(r: ParsedRecord): RecordKind {
  if (r && typeof r === 'object') {
    if (isCpeProductRecord(r)) return 'cpe-product';
    if (isNoticeRecord(r)) return 'notice';
    if (isIncidentRecord(r)) return 'incident';
    if (isAdvisoryRecord(r)) return 'advisory';
    if (isTechniqueRecord(r)) return 'technique';
    if (isVulnRecord(r)) return 'vuln';
    if (isVulnrichmentRecord(r)) return 'vulnrichment';
    if (isSignalRecord(r)) return 'signal';
  }
  throw new Error('linker: unrecognised record');
}
