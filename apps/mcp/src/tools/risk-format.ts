import { SSVC_VALUES } from '@ti/core/ssvc';
import { arr, type JsonSchema, nstr, num, obj, str } from '../schema';
import { date, list, matching, numOrNull, rec } from './common';

/**
 * EPSS detail and CISA's SSVC decision for `mti_get_entry` (SPEC epss-vulnrichment, part E). Every value is
 * checked against a pattern or a known set; nothing from the API is passed through unchecked.
 */

const MODEL_RE = /^v?[0-9]{4}\.[0-9]{2}\.[0-9]{2}$|^v[0-9][A-Za-z0-9.-]{0,20}$/;
const VERSION_RE = /^[0-9][0-9.]{0,15}$/;
const VECTOR_RE = /^[A-Za-z0-9:/.]{1,250}$/;
const CWE_RE = /^CWE-\d{1,7}$/;
// The API sends up to 60 stored points (the oldest is the value before the window) plus the current one.
const MAX_POINTS = 61;

const nullable = (s: JsonSchema): JsonSchema => ({ ...s, type: ['object', 'null'] });

export const EPSS_OUT_SCHEMA = nullable(
  obj({
    score: num(),
    percentile: num(),
    model: nstr(32),
    scoreDate: nstr(40),
    asOf: nstr(40),
    history: arr(obj({ day: str(40), score: num(), percentile: num() }), MAX_POINTS),
  }),
);

export const SSVC_OUT_SCHEMA = nullable(
  obj({
    exploitation: nstr(16),
    automatable: nstr(16),
    technicalImpact: nstr(16),
    version: nstr(16),
    decidedAt: nstr(40),
    kevAdded: nstr(40),
    cvss: num(),
    cvssVersion: nstr(16),
    cvssVector: nstr(250),
    cwe: arr(str(16), 20),
    updated: nstr(40),
  }),
);

const unit = (v: unknown): number | null => {
  const n = numOrNull(v);
  return n !== null && n >= 0 && n <= 1 ? n : null;
};
const oneOf = (allowed: readonly string[], v: unknown): string | null =>
  typeof v === 'string' && allowed.includes(v) ? v : null;

export function cleanEpss(v: unknown) {
  const e = rec(v);
  const score = unit(e.score);
  if (score === null) return null;
  const history = list(e.history)
    .map(rec)
    .flatMap((p) => {
      const day = date(p.day);
      const s = unit(p.score);
      return day && s !== null ? [{ day, score: s, percentile: unit(p.percentile) }] : [];
    })
    .slice(-MAX_POINTS);
  return {
    score,
    percentile: unit(e.percentile),
    model: matching(e.model, MODEL_RE),
    scoreDate: date(e.scoreDate),
    asOf: date(e.asOf),
    history,
  };
}

export function cleanSsvc(v: unknown) {
  const s = rec(v);
  const updated = date(s.updated);
  if (!updated) return null;
  const cvss = numOrNull(s.cvss);
  return {
    exploitation: oneOf(SSVC_VALUES.exploitation, s.exploitation),
    automatable: oneOf(SSVC_VALUES.automatable, s.automatable),
    technicalImpact: oneOf(SSVC_VALUES.technicalImpact, s.technicalImpact),
    version: matching(s.version, VERSION_RE),
    decidedAt: date(s.decidedAt),
    kevAdded: date(s.kevAdded),
    cvss: cvss !== null && cvss >= 0 && cvss <= 10 ? cvss : null,
    cvssVersion: matching(s.cvssVersion, VERSION_RE),
    cvssVector: matching(s.cvssVector, VECTOR_RE),
    cwe: list(s.cwe)
      .filter((c): c is string => typeof c === 'string' && CWE_RE.test(c))
      .slice(0, 20),
    updated,
  };
}
