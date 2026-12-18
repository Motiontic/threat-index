import { isOwnerRepo, type LinkRole, linkMentions } from '@ti/core/advisory-text';
import { normaliseRepo } from '@ti/core/fix-commits';
import { isCve, normaliseId } from '@ti/core/ids';
import type { AdvisoryRecord, Affected, FixRef, ParseResult, VulnRecord } from '@ti/core/types';
import { MAX_FIXES, matchFixUrl } from './fixes';

/**
 * One published GitHub repository security advisory (`GET /repos/{repo}/security-advisories`), as the
 * `repo-advisories` pattern hands it on: `{ repo, advisory, prMerges? }`. Gives an advisory record of source
 * `github-repo-advisories` keyed by its GHSA id, and, when it names no CVE, a vuln record of the same id so the
 * entry has a title and a date (the alias joins it to the CVE if one is assigned later).
 *
 * Fixes come from the advisory's text, since a repository advisory has no `references`: commit links (GitHub,
 * GitLab, Bitbucket), PR and merge-request links, and own-repo PRs the pattern read as merged (`prMerges`). Each
 * takes the role its sentence gives it (see fixesOfRepoAdvisory): only a link the text names as the fix can reach
 * medium confidence.
 * Affected packages are kept for display only (no `rangeType`): GitHub's range text is not matched against
 * versions until reviewed.
 */

const SOURCE = 'github-repo-advisories';
const GHSA = /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/;
const FULL_SHA = /^[0-9a-f]{40}$/;
const CWE = /^CWE-\d+$/;
const MAX_AFFECTED = 50;

/** GitHub's repository-advisory ecosystem names, as OSV and the reviewed database spell them. */
export const ECOSYSTEMS: Readonly<Record<string, string>> = {
  npm: 'npm',
  pip: 'PyPI',
  maven: 'Maven',
  nuget: 'NuGet',
  composer: 'Packagist',
  rubygems: 'RubyGems',
  rust: 'crates.io',
  go: 'Go',
  erlang: 'Hex',
  actions: 'GitHub Actions',
  pub: 'Pub',
  swift: 'SwiftURL',
};

const KNOWN = new Set([
  'ghsa_id',
  'cve_id',
  'url',
  'html_url',
  'summary',
  'description',
  'severity',
  'author',
  'publisher',
  'identifiers',
  'state',
  'created_at',
  'updated_at',
  'published_at',
  'closed_at',
  'withdrawn_at',
  'submission',
  'vulnerabilities',
  'cvss',
  'cvss_severities',
  'cwes',
  'cwe_ids',
  'credits',
  'credits_detailed',
  'collaborating_users',
  'collaborating_teams',
  'private_fork',
  'comments',
]);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' && v.trim() !== '' ? v : undefined);

function cut(s: string, max: number, ellipsis: boolean): string {
  if (s.length <= max) return s;
  let out = s.slice(0, ellipsis ? max - 1 : max);
  const last = out.charCodeAt(out.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) out = out.slice(0, -1);
  return ellipsis ? `${out}…` : out;
}

function toIso(v: unknown): string | undefined {
  const s = str(v);
  if (!s) return undefined;
  const t = Date.parse(s);
  return Number.isNaN(t) ? undefined : new Date(t).toISOString();
}

/** `2.9.2` from `>= 2.9.2` or `2.9.2`; undefined when the text names more than one version. */
function fixedOf(patched: string | undefined): string | undefined {
  if (!patched) return undefined;
  const m = /^\s*(?:>=\s*)?([0-9A-Za-z][0-9A-Za-z.+_-]{0,63})\s*$/.exec(patched);
  return m?.[1];
}

function affectedOf(a: Obj): Affected[] {
  const out: Affected[] = [];
  for (const v of Array.isArray(a.vulnerabilities) ? a.vulnerabilities : []) {
    if (!isObj(v) || !isObj(v.package)) continue;
    const eco = str(v.package.ecosystem)?.toLowerCase();
    const name = str(v.package.name)?.trim();
    if (!eco || !name || name.length > 214) continue;
    const entry: Affected = { ecosystem: ECOSYSTEMS[eco] ?? eco, name };
    const range = str(v.vulnerable_version_range)?.trim();
    if (range) entry.range = cut(range, 200, true);
    const fixed = fixedOf(str(v.patched_versions));
    if (fixed) entry.fixed = fixed;
    out.push(entry);
    if (out.length === MAX_AFFECTED) break;
  }
  return out;
}

/** A merged PR older than this before the advisory's publication is not taken as its fix without a second look. */
export const MAX_FIX_AGE_DAYS = 365;
const DAY = 86_400_000;

/**
 * Fixes named by the advisory's text and its PRs' merge commits, strongest first, at most MAX_FIXES. Each link takes
 * the role its sentence gives it (`linkMentions`):
 * - fix: a commit as `ref_fix`, a PR's merge commit as `ref_fix` (the only kinds the derive makes medium for this
 *   source), the PR itself as `pr`;
 * - ambiguous: a commit as `ref_web`, a PR's merge commit as `ref_other` (both low), the PR as `pr`;
 * - context (the change that introduced the bug, an earlier or another advisory's fix): nothing.
 * A PR merged more than MAX_FIX_AGE_DAYS before `published` is ambiguous even when named as the fix.
 */
export function fixesOfRepoAdvisory(
  repo: string,
  text: string,
  prMerges: unknown,
  opts: { selfIds?: ReadonlySet<string>; published?: string } = {},
): FixRef[] {
  const own = normaliseRepo(`https://github.com/${repo}`);
  const found = new Map<string, FixRef>();
  const add = (f: FixRef) => {
    const k = f.sha !== undefined ? `${f.repo} ${f.sha}` : `${f.repo} pr:${f.pr}`;
    const prev = found.get(k);
    if (!prev || RANK[f.kind] > RANK[prev.kind]) found.set(k, f);
  };
  const mentions = linkMentions(text, repo, opts.selfIds);
  const prRole = new Map<number, LinkRole>();
  for (const m of mentions) if (m.pr !== undefined) prRole.set(m.pr, m.role);
  const published = opts.published ? Date.parse(opts.published) : Number.NaN;
  for (const m of Array.isArray(prMerges) ? prMerges : []) {
    if (!own || !isObj(m) || typeof m.sha !== 'string' || !FULL_SHA.test(m.sha)) continue;
    if (typeof m.pr !== 'number' || !Number.isSafeInteger(m.pr) || m.pr <= 0) continue;
    let role = prRole.get(m.pr);
    // Read by an earlier pattern for a `#N` the text does not name as a PR now, or named as context: not a fix.
    if (role === undefined || role === 'context') continue;
    const merged = typeof m.merged_at === 'string' ? Date.parse(m.merged_at) : Number.NaN;
    if (role === 'fix' && merged < published - MAX_FIX_AGE_DAYS * DAY) role = 'ambiguous';
    add({ repo: own, sha: m.sha, kind: role === 'fix' ? 'ref_fix' : 'ref_other' });
    add({ repo: own, pr: m.pr, kind: 'pr' });
  }
  for (const { url, role } of mentions) {
    if (url === undefined || role === 'context') continue;
    const m = matchFixUrl(url);
    if (!m) continue;
    // Only full SHAs are stored; a short link is dropped, as in fixesOf.
    if (m.sha !== undefined && FULL_SHA.test(m.sha))
      add({ repo: m.repo, sha: m.sha, kind: role === 'fix' ? 'ref_fix' : 'ref_web' });
    else if (m.pr !== undefined) add({ repo: m.repo, pr: m.pr, kind: 'pr' });
  }
  return [...found.values()].sort((x, y) => RANK[y.kind] - RANK[x.kind]).slice(0, MAX_FIXES);
}
const RANK = { git_range: 4, ref_fix: 3, ref_web: 2, ref_other: 1, pr: 0 } as const;

export function parseRepoAdvisory(input: unknown): ParseResult<VulnRecord | AdvisoryRecord> {
  if (!isObj(input) || !isObj(input.advisory)) throw new Error('github-repo-advisory: no advisory');
  const repo = str(input.repo);
  if (!repo || !isOwnerRepo(repo)) throw new Error('github-repo-advisory: missing or unsafe repo');
  const a = input.advisory;
  const rawId = str(a.ghsa_id);
  if (!rawId || !GHSA.test(rawId)) throw new Error('github-repo-advisory: missing or unsafe ghsa_id');
  const modified = toIso(a.updated_at);
  if (!modified) throw new Error(`github-repo-advisory: ${rawId}: missing updated_at`);
  const id = normaliseId(rawId);
  const cveRaw = str(a.cve_id);
  const vulnKey = cveRaw && isCve(normaliseId(cveRaw)) ? normaliseId(cveRaw) : null;
  const withdrawn = str(a.withdrawn_at) !== undefined;
  const published = toIso(a.published_at);
  const title = str(a.summary)?.trim();
  const description = str(a.description) ?? '';
  const summary = cut((title ?? description.slice(0, 2000)).replace(/\s+/g, ' ').trim(), 300, true);
  const html = str(a.html_url);
  const url =
    html && /^https:\/\/github\.com\/[^/]+\/[^/]+\/security\/advisories\/GHSA-/i.test(html)
      ? html
      : `https://github.com/${repo}/security/advisories/${id}`;

  const advisory: AdvisoryRecord = {
    source: SOURCE,
    sourceId: id,
    vulnKey,
    status: withdrawn ? 'withdrawn' : 'active',
    modified,
    url,
    affected: affectedOf(a),
    reviewed: false,
  };
  if (published) advisory.published = published;
  if (summary) advisory.summary = summary;
  const severity = str(a.severity)?.trim();
  if (severity && /^[a-z]{1,16}$/i.test(severity)) advisory.severity = severity.toUpperCase();
  if (!withdrawn) {
    const selfIds = new Set([id.toUpperCase(), ...(vulnKey ? [vulnKey.toUpperCase()] : [])]);
    const fixes = fixesOfRepoAdvisory(repo, description, input.prMerges, { selfIds, published });
    if (fixes.length > 0) {
      advisory.fixes = fixes;
      advisory.cveCount = vulnKey ? 1 : 0;
    }
  }

  const cwe = (Array.isArray(a.cwe_ids) ? a.cwe_ids : []).filter(
    (c): c is string => typeof c === 'string' && CWE.test(c),
  );
  const records: (VulnRecord | AdvisoryRecord)[] = [];
  if (vulnKey === null) {
    const vuln: VulnRecord = {
      key: id,
      kind: 'ghsa',
      title: cut(title || id, 200, false),
      summary,
      modified,
      cwe: [...new Set(cwe)],
      aliases: [],
      source: SOURCE,
    };
    if (published) vuln.published = published;
    records.push(vuln);
  }
  records.push(advisory);
  return { records, unknownFields: Object.keys(a).filter((k) => !KNOWN.has(k)) };
}

export const parse = (input: unknown) => parseRepoAdvisory(input);
