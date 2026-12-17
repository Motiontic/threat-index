/** CISA's SSVC decision points as stored in `vulnrichment` (lower case). Anything else is not stored. */
export const SSVC_VALUES = {
  exploitation: ['none', 'poc', 'active'],
  automatable: ['no', 'yes'],
  technicalImpact: ['partial', 'total'],
} as const;

export type SsvcPoint = keyof typeof SSVC_VALUES;

/** The option names CISA writes in `metrics[].other.content.options[]`, lower case. */
export const SSVC_OPTION_NAMES: Record<string, SsvcPoint> = {
  exploitation: 'exploitation',
  automatable: 'automatable',
  'technical impact': 'technicalImpact',
};

export function ssvcValue(point: SsvcPoint, raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const v = raw.trim().toLowerCase();
  return (SSVC_VALUES[point] as readonly string[]).includes(v) ? v : undefined;
}
