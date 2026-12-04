import type { FixKind, FixRef } from '@ti/core/types';

/**
 * Fix commits and pull requests named by an OSV record (SPEC fix-commits, part A). Pure code: no requests,
 * the same in Workers and E2B. Sources of a fix:
 * - `affected[].ranges[]` of type GIT: each 40-hex `fixed` event of the range's `repo`;
 * - `references[]`: GitHub, GitLab (any host) and Bitbucket commit links, GitHub PRs and GitLab merge requests.
 * An `INTRODUCED` reference names the commit that added the bug, so it is never a fix.
 */

export const MAX_FIXES = 50;
const MAX_REPO_LENGTH = 300;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

const FULL_SHA = /^[0-9a-f]{40}$/i;
const SHA = '([0-9a-f]{7,40})';
const PATH_CHARS = /^[A-Za-z0-9._~/-]+$/;
/** Hosts whose paths are case-insensitive: their repo paths are lower-cased. */
const CASELESS_HOSTS = new Set(['github.com', 'gitlab.com', 'bitbucket.org']);

const RANK: Record<FixKind, number> = { git_range: 4, ref_fix: 3, ref_web: 2, ref_other: 1, pr: 0 };

export interface FixSkips {
  /** A GIT range `fixed` value that is not 40 hex characters. */
  badSha: number;
  /** A repo URL that could not be normalised. */
  badRepo: number;
  /** A commit link in an INTRODUCED reference. */
  introducedRef: number;
  /** Fixes past MAX_FIXES. */
  overCap: number;
}

export const emptySkips = (): FixSkips => ({ badSha: 0, badRepo: 0, introducedRef: 0, overCap: 0 });

/**
 * The canonical form of a repository URL: https, lower-case host without `www.`, no `.git`, trailing `/`, query or
 * fragment. github.com, gitlab.com and bitbucket.org paths are lower-cased. Null when it cannot be one.
 */
export function normaliseRepo(raw: string): string | null {
  let s = raw.trim();
  if (s.length === 0 || s.length > MAX_REPO_LENGTH * 2) return null;
  s = s
    .replace(/^git\+/i, '')
    .replace(/^git:\/\//i, 'https://')
    .replace(/^http:\/\//i, 'https://');
  if (!/^https:\/\//i.test(s)) return null;
  // Dot segments and escapes would be rewritten by URL: refuse them instead of guessing what was meant.
  if (/\/\.\.?(?=[/?#]|$)|%/.test(s)) return null;
  let url: URL;
  try {
    url = new URL(s);
  } catch {
    return null;
  }
  if (url.username || url.password || url.port) return null;
  const host = url.hostname.toLowerCase().replace(/^www\./, '');
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) return null;
  let path = url.pathname
    .replace(/\/+$/, '')
    .replace(/\.git$/i, '')
    .replace(/\/+$/, '');
  if (
    !path ||
    path === '/' ||
    !PATH_CHARS.test(path) ||
    path.includes('//') ||
    /(^|\/)\.\.?(\/|$)/.test(path)
  )
    return null;
  const segments = path.split('/').filter(Boolean);
  if (CASELESS_HOSTS.has(host)) {
    path = path.toLowerCase();
    if (host !== 'gitlab.com' && segments.length !== 2) return null;
    if (host === 'gitlab.com' && segments.length < 2) return null;
  }
  const out = `https://${host}${path}`;
  return out.length > MAX_REPO_LENGTH ? null : out;
}

/** The web address of a commit or PR, built by MTI (never copied from a source). */
export function fixUrl(repo: string, ref: { sha?: string; pr?: number }): string {
  const host = new URL(repo).hostname;
  const gitlab = host === 'gitlab.com' || host.startsWith('gitlab.');
  if (ref.sha !== undefined) {
    if (host === 'github.com') return `${repo}/commit/${ref.sha}`;
    if (host === 'bitbucket.org') return `${repo}/commits/${ref.sha}`;
    if (gitlab) return `${repo}/-/commit/${ref.sha}`;
    return repo;
  }
  if (ref.pr !== undefined) {
    if (host === 'github.com') return `${repo}/pull/${ref.pr}`;
    if (gitlab) return `${repo}/-/merge_requests/${ref.pr}`;
  }
  return repo;
}

interface Match {
  repo: string;
  sha?: string;
  pr?: number;
}

const GITHUB_COMMIT = new RegExp(
  `^https?://(?:www\\.)?github\\.com/([^/?#]+/[^/?#]+)/(?:commit|pull/\\d+/commits)/${SHA}(?=$|[/?#.])`,
  'i',
);
const GITHUB_PR =
  /^https?:\/\/(?:www\.)?github\.com\/([^/?#]+\/[^/?#]+)\/pull\/(\d{1,9})(?=$|[/?#])(?!\/commits\/)/i;
const GITLAB_COMMIT = new RegExp(`^(https?://[^/?#]+)/([^?#]+?)/-/commit/${SHA}(?=$|[/?#.])`, 'i');
const GITLAB_MR = /^(https?:\/\/[^/?#]+)\/([^?#]+?)\/-\/merge_requests\/(\d{1,9})(?=$|[/?#])/i;
const BITBUCKET_COMMIT = new RegExp(
  `^https?://(?:www\\.)?bitbucket\\.org/([^/?#]+/[^/?#]+)/commits/${SHA}(?=$|[/?#.])`,
  'i',
);

/** A commit or PR link in a reference url, or null. */
export function matchFixUrl(url: string): Match | null {
  let m = GITHUB_COMMIT.exec(url);
  if (m) return withRepo(`https://github.com/${m[1]}`, { sha: (m[2] as string).toLowerCase() });
  m = GITLAB_COMMIT.exec(url);
  if (m) return withRepo(`${m[1]}/${m[2]}`, { sha: (m[3] as string).toLowerCase() });
  m = BITBUCKET_COMMIT.exec(url);
  if (m) return withRepo(`https://bitbucket.org/${m[1]}`, { sha: (m[2] as string).toLowerCase() });
  m = GITHUB_PR.exec(url);
  if (m) return withRepo(`https://github.com/${m[1]}`, { pr: Number(m[2]) });
  m = GITLAB_MR.exec(url);
  if (m) return withRepo(`${m[1]}/${m[2]}`, { pr: Number(m[3]) });
  return null;
}

function withRepo(raw: string, ref: { sha?: string; pr?: number }): Match | null {
  const repo = normaliseRepo(raw);
  if (!repo) return null;
  if (ref.pr !== undefined && (!Number.isSafeInteger(ref.pr) || ref.pr < 1)) return null;
  return { repo, ...ref };
}

function kindOfReference(type: unknown): FixKind {
  if (type === 'FIX') return 'ref_fix';
  if (type === 'WEB') return 'ref_web';
  return 'ref_other';
}

/**
 * Every fix the record names, strongest evidence first (GIT ranges, then references in record order), at most
 * MAX_FIXES. One entry per (repo, sha) or (repo, pr), with the strongest kind seen. A short SHA that prefixes a
 * full SHA of the same repo is folded into it.
 */
export function fixesOf(osv: Obj, skips: FixSkips = emptySkips()): FixRef[] {
  const found: FixRef[] = [];
  const add = (f: FixRef) => found.push(f);

  for (const entry of Array.isArray(osv.affected) ? osv.affected : []) {
    if (!isObj(entry)) continue;
    for (const r of Array.isArray(entry.ranges) ? entry.ranges : []) {
      if (!isObj(r) || r.type !== 'GIT') continue;
      const repo = typeof r.repo === 'string' ? normaliseRepo(r.repo) : null;
      const events = Array.isArray(r.events) ? r.events : [];
      const fixed = events.filter((e): e is Obj => isObj(e) && typeof e.fixed === 'string');
      if (fixed.length === 0) continue;
      if (!repo) {
        skips.badRepo += 1;
        continue;
      }
      for (const e of fixed) {
        const sha = (e.fixed as string).trim();
        if (!FULL_SHA.test(sha)) {
          skips.badSha += 1;
          continue;
        }
        add({ repo, sha: sha.toLowerCase(), kind: 'git_range' });
      }
    }
  }

  for (const ref of Array.isArray(osv.references) ? osv.references : []) {
    if (!isObj(ref) || typeof ref.url !== 'string') continue;
    const m = matchFixUrl(ref.url.trim());
    if (!m) continue;
    if (m.sha !== undefined) {
      if (ref.type === 'INTRODUCED') {
        skips.introducedRef += 1;
        continue;
      }
      add({ repo: m.repo, sha: m.sha, kind: kindOfReference(ref.type) });
    } else if (m.pr !== undefined) {
      if (ref.type === 'INTRODUCED') continue;
      add({ repo: m.repo, pr: m.pr, kind: 'pr' });
    }
  }

  return mergeFixes(found, skips);
}

const keyOf = (f: FixRef) => (f.sha !== undefined ? `${f.repo} ${f.sha}` : `${f.repo} pr:${f.pr}`);

function mergeFixes(found: FixRef[], skips: FixSkips): FixRef[] {
  const fullByRepo = new Map<string, string[]>();
  for (const f of found)
    if (f.sha?.length === 40) fullByRepo.set(f.repo, [...(fullByRepo.get(f.repo) ?? []), f.sha]);

  const byKey = new Map<string, FixRef>();
  const order: string[] = [];
  for (const f of found) {
    let item = f;
    if (f.sha !== undefined && f.sha.length < 40) {
      const full = (fullByRepo.get(f.repo) ?? []).find((s) => s.startsWith(f.sha as string));
      if (full) item = { ...f, sha: full };
    }
    const k = keyOf(item);
    const prev = byKey.get(k);
    if (!prev) {
      byKey.set(k, item);
      order.push(k);
    } else if (RANK[item.kind] > RANK[prev.kind]) {
      byKey.set(k, { ...prev, kind: item.kind });
    }
  }
  const out = order.map((k) => byKey.get(k) as FixRef);
  if (out.length > MAX_FIXES) skips.overCap += out.length - MAX_FIXES;
  return out.slice(0, MAX_FIXES);
}
