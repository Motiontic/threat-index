import { type OsvProfile, parseOsv } from './osv';

/**
 * OpenSSF malicious-packages. `MAL-0000-<origin>-<hash>` files are temporary placeholders that vanish
 * once an id is allocated; keeping them would leave orphan rows.
 */
const PROFILE: OsvProfile = {
  source: 'openssf-malicious-packages',
  keep: (id) => id.startsWith('MAL-') && !id.startsWith('MAL-0000-'),
};

/** `osv/malicious/<eco>/<pkg>/MAL-0000-….json`: a placeholder file, named before its id is allocated. */
const PLACEHOLDER_FILE = /(?:^|\/)MAL-0000-[^/]*\.json$/;

/**
 * Since 7 Dec 2026 upstream commits placeholder files with no `id` field at all, so they are skipped by
 * path before the id check: a commit made only of placeholders must not fail every item (which stopped the
 * cursor for good).
 */
function isPlaceholder(input: unknown): boolean {
  if (typeof input !== 'object' || input === null || 'id' in input) return false;
  const path = (input as { path?: unknown }).path;
  return typeof path === 'string' && PLACEHOLDER_FILE.test(path);
}

export function parse(input: unknown) {
  if (isPlaceholder(input)) return { records: [], unknownFields: [] };
  return parseOsv(input, PROFILE);
}
