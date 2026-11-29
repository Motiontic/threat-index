/** Change kinds: the `kind` column of ti_signals `changes`. The CHECK list in the migrations must match. */

export type ChangeKind =
  | 'newly_exploited'
  | 'public_exploit'
  | 'epss_band'
  | 'fix_released'
  | 'cvss_change'
  | 'breach_notice'
  | 'new_advisory'
  /** A new vulnerability that names a vendor product. Written by the linker (a later change). */
  | 'new_vuln';

export const CHANGE_KINDS: readonly ChangeKind[] = [
  'newly_exploited',
  'public_exploit',
  'epss_band',
  'fix_released',
  'cvss_change',
  'breach_notice',
  'new_advisory',
  'new_vuln',
];
