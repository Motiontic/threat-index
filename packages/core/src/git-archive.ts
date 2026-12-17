/**
 * The cursor a git source's load leaves behind. A scheduled first load (packages/patterns/src/git.ts) asks E2B for
 * `https://github.com/<repo>/archive/<sha>.tar.gz` and sends `{ kind: 'commit', value: <sha> }` as the job's target
 * cursor; ti-api stores that cursor when the job completes, and the next tick reads changes from there.
 *
 * A first load started by hand (`start-job --kind first-load --source … --url …archive/<sha>.tar.gz`) sends no
 * cursor. On 17 Dec 2026 that left CISA Vulnrichment with none, so the 18:00 tick ran a second first load of the
 * same ~240,000 rows. `archiveCursor` gives ti-api the cursor a scheduled load would have sent for that URL.
 */
import type { Cursor } from './types';

const SHA = /^[0-9a-f]{40}$/i;

/** The archive URL a git first load reads. */
export function gitArchiveUrl(repo: string, sha: string): string {
  return `https://github.com/${repo}/archive/${sha}.tar.gz`;
}

/** The commit cursor for `url` when it is `repo`'s archive at a full SHA; null for any other URL. */
export function archiveCursor(repo: string, url: string): Cursor | null {
  const prefix = `https://github.com/${repo}/archive/`;
  if (!url.startsWith(prefix) || !url.endsWith('.tar.gz')) return null;
  const sha = url.slice(prefix.length, -'.tar.gz'.length);
  return SHA.test(sha) ? { kind: 'commit', value: sha.toLowerCase() } : null;
}
