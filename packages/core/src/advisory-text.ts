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
 * What the advisory text says a link is (measured on 18 Dec 2026, `docs/evidence/repo-advisory-fix-precision`):
 * - fix: the sentence names it as the fix ("fixed in", "patched by", "resolved by", "Fix:"), or it sits under a
 *   Fix / Patches / Resolution heading and its sentence says nothing else about it (under a Root cause, Background
 *   or Credits heading such a link is context);
 * - ambiguous: a PR or commit link the text does not call the fix (a References list, a table row, a deployed
 *   revision);
 * - context: the sentence names it as the origin or the context of the bug, or as another advisory's fix
 *   ("introduced in", "root cause", "until", "incomplete fix", "the fix for GHSA-…", "mirroring #N").
 */
export type LinkRole = 'fix' | 'ambiguous' | 'context';

/**
 * Words that name a link as the fix when they come before it in its sentence (or anywhere in it, failing that).
 * Past tense only for "resolved" and "addressed": "resolves to" and "address" are how SSRF advisories talk about DNS.
 */
const FIX_CUE = /\b(?:fix(?:e[sd]|ing)?|patch(?:e[sd])?|resolved|addressed|mitigat\w*|remediated|closed)\b/gi;
/** Words before a link that make it a deployment or release pointer, not the fix itself. */
const DEPLOY_CUE = /\b(?:deploy(?:ed|ment)?|revision)\b/gi;
/**
 * Words that put every link of the sentence in the bug's history or in another fix: the change that introduced it,
 * its root cause, the version until which it existed, an earlier or incomplete fix, a sibling's fix to mirror, a
 * related PR.
 */
const CONTEXT_CUE =
  /\b(?:introduc\w*|root[ -]cause|regress\w*|incomplete|until|originally|original|earlier|previous(?:ly)?|prior|sibling|precedent|mirror\w*|nearest|was added|added in|found during|caused by|predates?|related|v\d+'s fix)\b/i;
/**
 * A heading over the fix: Fix, Fixed in, Fix commits, Patches, Resolution anywhere in it; Remediation or Mitigation
 * only as its first word ("Affected versions and remediation" also covers the bug's history).
 */
const FIX_HEADING =
  /^#{1,6}\s+(?:.*\b(?:fix(?:e[sd])?|fix commits?|patch(?:e[sd]|es)?|resolution|resolved)\b|\W*(?:remediation|mitigation)\b)/i;
/** A reporter's advice, not what the maintainers shipped ("Suggested remediation", "Recommended fix"). */
const ADVICE_HEADING = /^#{1,6}\s.*\b(?:suggest\w*|recommend\w*|propos\w*)\b/i;
/** A heading about the bug's history: a link under it that its sentence does not call the fix is context. */
const CONTEXT_HEADING = /^#{1,6}\s.*\b(?:root[ -]cause|introduc\w*|background|history|credits?|related)\b/i;
const HEADING = /^#{1,6}\s/;
const GHSA_IN_TEXT = /\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b/gi;
const CVE_IN_TEXT = /\bCVE-\d{4}-\d{4,}\b/gi;

/** Sentences of one line: split after `.`, `!` or `?` followed by a space (not inside a version such as 1.2.3). */
function sentences(line: string): { text: string; at: number }[] {
  const out: { text: string; at: number }[] = [];
  let start = 0;
  for (const m of line.matchAll(/[.!?](?:\*\*)?\s+(?=\S)/g)) {
    const end = (m.index as number) + m[0].length;
    out.push({ text: line.slice(start, end), at: start });
    start = end;
  }
  out.push({ text: line.slice(start), at: start });
  return out;
}

/** The kind of heading a line sits under: Fix / Patches, Root cause / Background / Credits, or any other. */
type Heading = 'fix' | 'context' | null;

/** What one sentence says, read once: whether it is context, and where its fix and deploy cues are. */
interface SentenceCues {
  context: boolean;
  /** Fix and deploy cues by position, in order. */
  cues: { at: number; role: LinkRole }[];
}

function cuesOf(sentence: string, selfIds: ReadonlySet<string>): SentenceCues {
  // A sentence about another advisory (its fix, its report) is context for this one.
  const otherAdvisory = [GHSA_IN_TEXT, CVE_IN_TEXT].some((re) =>
    [...sentence.matchAll(re)].some((m) => !selfIds.has(m[0].toUpperCase())),
  );
  if (CONTEXT_CUE.test(sentence) || otherAdvisory) return { context: true, cues: [] };
  const cues: { at: number; role: LinkRole }[] = [];
  for (const m of sentence.matchAll(FIX_CUE)) cues.push({ at: m.index as number, role: 'fix' });
  for (const m of sentence.matchAll(DEPLOY_CUE)) cues.push({ at: m.index as number, role: 'ambiguous' });
  cues.sort((a, b) => a.at - b.at);
  return { context: false, cues };
}

/**
 * What may stand between a link and a fix cue after it for the cue to be about the link: "#12 fixes", "#12, which
 * fixed", "#12 is the fix", "commit abc (the patch)". Any other word ("#12 made the route public, upgrade to the
 * patched release") puts the cue in another clause.
 */
const CUE_AFTER_GAP =
  /^[\s)\]`*"'(]*(?:[-\u2013\u2014:]\s*)?(?:,?\s*(?:which|that)\s+)?(?:(?:has|have|had|was|were|is|are|been|also|for|contains?|holds?|ships?|with|landed|lands|the|a|an|this|its)\s+)*$/i;
/** A cue inside a parenthesis that opens right after the link: "PR #13699 (token lifetime, GHSA fix)". */
const CUE_IN_PAREN_GAP = /^\s*\([^()]*$/;
/** The tail of a markdown link after its text: `](https://...)`. */
const MD_LINK_TAIL = /^\]\([^)\s]*\)/;

/**
 * The role of a link at `pos`..`end` in a sentence: context when the sentence is; else the nearest cue before the
 * link; else fix when the first cue after it is a fix cue about the link (CUE_AFTER_GAP, CUE_IN_PAREN_GAP); else what the heading it
 * sits under says.
 */
function roleAt(s: SentenceCues, text: string, pos: number, end: number, heading: Heading): LinkRole {
  if (s.context) return 'context';
  let nearest: LinkRole | null = null;
  for (const c of s.cues) if (c.at < pos) nearest = c.role;
  if (nearest) return nearest;
  const next = s.cues.find((c) => c.at >= end);
  if (next?.role === 'fix') {
    const gap = text.slice(end, next.at).replace(MD_LINK_TAIL, '');
    if (CUE_AFTER_GAP.test(gap) || CUE_IN_PAREN_GAP.test(gap)) return 'fix';
  }
  return heading ?? 'ambiguous';
}

/** At most this many distinct links are read from one text. */
const MAX_MENTIONS = MAX_TEXT_URLS + MAX_TEXT_PRS;

const ROLE_RANK: Record<LinkRole, number> = { context: 2, fix: 1, ambiguous: 0 };

/** One link mention: a PR number of the own repo or a URL, with its role. */
interface Mention {
  pr?: number;
  url?: string;
  role: LinkRole;
}

/**
 * Every own-repo PR and every URL in `text`, with the role the text gives it (see LinkRole). A link named in
 * several places takes the strongest role: context over fix over ambiguous, so a PR named once as the change that
 * introduced the bug is never taken as its fix. Fenced code blocks are skipped. `selfIds` are the advisory's own
 * GHSA and CVE ids (upper case): a sentence naming any other advisory is context.
 *
 * A bare `#N` is kept only when its role is fix or context: elsewhere it is as likely a list number, a stack frame, an anchor
 * or a finding's number as a PR (evidence §5: "Lookup #1", "attack vector #1", `#1 /tmp/poc.php(69)`, `(#3-0)`).
 */
export function linkMentions(
  text: string,
  repo: string,
  selfIds: ReadonlySet<string> = new Set(),
): Mention[] {
  const own = isOwnerRepo(repo) ? escapeRe(repo) : null;
  const prForms = own
    ? [
        {
          re: new RegExp(`https?://(?:www\\.)?github\\.com/${own}/pull/(\\d{1,9})(?![\\d/]*commits/)`, 'gi'),
          bare: false,
        },
        { re: new RegExp(`(?<![\\w/.-])${own}#(\\d{1,9})\\b`, 'gi'), bare: false },
        { re: /\b(?:PR|pull request|pull)\s*:?\s*\[?`?#(\d{1,9})\b/gi, bare: false },
        // Not an anchor (`](#3-0)`), an entity (`&#18;`) or a word's suffix (`page#17`); not `#3-0`.
        { re: /(?<![\w/&#-]|\]\()#(\d{1,9})\b(?!-\d)/g, bare: true },
      ]
    : [];
  const out = new Map<string, Mention>();
  const put = (key: string, m: Mention) => {
    const prev = out.get(key);
    if (!prev ? out.size < MAX_MENTIONS : ROLE_RANK[m.role] > ROLE_RANK[prev.role]) out.set(key, m);
  };
  let heading: Heading = null;
  let fenced = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*(?:```|~~~)/.test(line)) {
      fenced = !fenced;
      continue;
    }
    if (fenced) continue;
    if (HEADING.test(line))
      heading = CONTEXT_HEADING.test(line)
        ? 'context'
        : FIX_HEADING.test(line) && !ADVICE_HEADING.test(line)
          ? 'fix'
          : null;
    for (const s of sentences(line)) {
      const cues = cuesOf(s.text, selfIds);
      const role = (pos: number, end: number) => roleAt(cues, s.text, pos, end, heading);
      for (const m of s.text.matchAll(URL_RE)) {
        const url = m[0].replace(/[.,;:!?*_~]+$/, '');
        put(`u ${url}`, { url, role: role(m.index as number, (m.index as number) + url.length) });
      }
      const seen = new Set<number>();
      for (const { re, bare } of prForms)
        for (const m of s.text.matchAll(re)) {
          const n = Number(m[1]);
          if (!Number.isSafeInteger(n) || n <= 0) continue;
          const r = role(m.index as number, (m.index as number) + m[0].length);
          // A bare `#N` already matched as `PR #N` or a link in this sentence keeps that reading. One the text
          // neither calls the fix nor puts in the bug's context is not taken as a PR at all.
          if (bare && (seen.has(n) || r === 'ambiguous')) continue;
          seen.add(n);
          put(`p ${n}`, { pr: n, role: r });
        }
    }
  }
  return [...out.values()];
}

/**
 * The PR numbers `text` names in `repo` ('owner/name', any case), fix first, then ambiguous, never context: a full
 * PR link, `<repo>#N` or `PR #N` in any role but context, and a bare `#N` only as the fix. At most MAX_TEXT_PRS.
 * A `#N` may still be an issue: the pattern asks the pulls API, which answers 404 for an issue.
 */
export function ownRepoPrs(text: string, repo: string, selfIds: ReadonlySet<string> = new Set()): number[] {
  const prs = linkMentions(text, repo, selfIds).filter((m) => m.pr !== undefined && m.role !== 'context');
  return prs
    .sort((a, b) => ROLE_RANK[b.role] - ROLE_RANK[a.role])
    .map((m) => m.pr as number)
    .slice(0, MAX_TEXT_PRS);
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
