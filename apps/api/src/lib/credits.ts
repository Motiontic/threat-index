import type { Credit } from '@ti/core/api';
import { NVD_NOTICE } from '@ti/core/licence';
import { SOURCE_BY_ID } from '@ti/sources/registry';
import type { DisplayMap } from './preview';

/** Legacy shape, kept because the search route is built against it. New code uses `creditsFor`. */
export function credits(sourceIds: string[]): { source: string; text: string }[] {
  const out = sourceIds.map((id) => ({ source: id, text: SOURCE_BY_ID.get(id)?.credit ?? `Source: ${id}` }));
  if (sourceIds.includes('nvd') && !out.some((c) => c.text === NVD_NOTICE))
    out.push({ source: 'nvd', text: NVD_NOTICE });
  return out;
}

/**
 * One credit per unique visible source id, in first-seen order. Hidden and unknown ids are skipped.
 * The `nvd` credit carries the NVD notice and appears once.
 */
export function creditsFor(sourceIds: readonly string[], display: DisplayMap): Credit[] {
  const out: Credit[] = [];
  const seen = new Set<string>();
  for (const id of sourceIds) {
    if (seen.has(id)) continue;
    seen.add(id);
    const source = SOURCE_BY_ID.get(id);
    if (!source) continue;
    const mode = display.get(id) ?? 'hidden';
    if (mode === 'hidden') continue;
    out.push({ sourceId: id, name: source.name, text: id === 'nvd' ? NVD_NOTICE : source.credit });
  }
  return out;
}

const REPO_ADVISORY_URL =
  /^https:\/\/github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)\/security\/advisories\/GHSA-/;

/**
 * The `github-repo-advisories` credit names the repositories that published the entry's advisories (from each
 * advisory's URL, `https://github.com/<owner>/<repo>/security/advisories/<GHSA>`), with the first advisory's URL.
 * Other credits, and one whose URLs name no repo, are unchanged.
 */
export function withRepoAdvisoryCredit(
  credits: Credit[],
  advisoryUrls: readonly (string | null)[],
): Credit[] {
  const repos: string[] = [];
  let first: string | undefined;
  for (const u of advisoryUrls) {
    const m = u ? REPO_ADVISORY_URL.exec(u) : null;
    if (!m || !u) continue;
    first ??= u;
    if (!repos.includes(m[1] as string)) repos.push(m[1] as string);
  }
  if (repos.length === 0) return credits;
  return credits.map((c) =>
    c.sourceId === 'github-repo-advisories'
      ? {
          ...c,
          text: `Source: GitHub security advisory published by ${repos.length === 1 ? 'the repository' : 'the repositories'} ${repos.join(', ')}`,
          url: first,
        }
      : c,
  );
}
