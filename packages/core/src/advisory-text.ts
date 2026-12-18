/**
 * Links in the text of a GitHub repository security advisory (its Markdown `description`). Pure code, shared by the
 * `repo-advisories` pattern (which PRs to read for their merge commit) and the `github-repo-advisory` parser (fix
 * commits and PRs). A repository advisory has no `references` list: its fix links are in the text, as full URLs,
 * `owner/repo#N` or a bare `#N` (which GitHub links to the advisory's own repo).
 */

/** At most this many URLs are taken from one text. */
export const MAX_TEXT_URLS = 200;
/** At most this many own-repo PR numbers are taken from one text. */
export const MAX_TEXT_PRS = 20;

const URL_RE = /https?:\/\/[^\s<>"'`()[\]{}]+/gi;
const OWNER_REPO = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

/** A GitHub 'owner/name' with no `.` or `..` segment. */
export function isOwnerRepo(s: string): boolean {
  return OWNER_REPO.test(s) && s.split('/').every((p) => p !== '.' && p !== '..');
}
const FULL_SHA = /^[0-9a-f]{40}$/i;

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Every http(s) URL in `text`, in order, without trailing punctuation, at most MAX_TEXT_URLS, no duplicates. */
export function textUrls(text: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const m of text.matchAll(URL_RE)) {
    const url = m[0].replace(/[.,;:!?*_~]+$/, '');
    if (seen.has(url)) continue;
    seen.add(url);
    out.push(url);
    if (out.length === MAX_TEXT_URLS) break;
  }
  return out;
}

/**
 * The PR numbers `text` names in `repo` ('owner/name', any case): `https://github.com/<repo>/pull/N`, `<repo>#N`
 * and a bare `#N`. A bare `#N` may be an issue: the pattern asks the pulls API, which answers 404 for an issue.
 */
export function ownRepoPrs(text: string, repo: string): number[] {
  if (!isOwnerRepo(repo)) return [];
  const r = escapeRe(repo);
  const res = [
    new RegExp(`https?://(?:www\\.)?github\\.com/${r}/pull/(\\d{1,9})(?![\\d/]*commits/)`, 'gi'),
    new RegExp(`(?<![\\w/.-])${r}#(\\d{1,9})\\b`, 'gi'),
    /(?<![\w/&#-])#(\d{1,9})\b/g,
  ];
  const out: number[] = [];
  for (const re of res)
    for (const m of text.matchAll(re)) {
      const n = Number(m[1]);
      if (Number.isSafeInteger(n) && n > 0 && !out.includes(n)) out.push(n);
      if (out.length === MAX_TEXT_PRS) return out;
    }
  return out;
}

/** True when `urls` hold a full-SHA commit link into `repo` ('owner/name', any case) on github.com. */
export function namesOwnCommit(urls: readonly string[], repo: string): boolean {
  if (!isOwnerRepo(repo)) return false;
  const re = new RegExp(
    `^https?://(?:www\\.)?github\\.com/${escapeRe(repo)}/(?:commit|pull/\\d+/commits)/([0-9a-f]{40})(?=$|[/?#.])`,
    'i',
  );
  return urls.some((u) => {
    const m = re.exec(u);
    return m !== null && FULL_SHA.test(m[1] as string);
  });
}
