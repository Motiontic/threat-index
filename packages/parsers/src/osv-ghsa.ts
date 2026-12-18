import { type OsvProfile, parseOsv } from './osv';

export const GHSA_PROFILE: OsvProfile = {
  source: 'github-advisory-db',
  keep: (id) => id.startsWith('GHSA-'),
  fixes: true,
  withdrawnEntries: true,
};

export function parse(input: unknown) {
  return parseOsv(input, GHSA_PROFILE);
}
