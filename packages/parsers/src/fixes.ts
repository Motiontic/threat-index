import { KERNEL_MAINLINE_REPO, KERNEL_STABLE_REPO, normaliseRepo } from '@ti/core/fix-commits';
import type { FixKind, FixRef } from '@ti/core/types';

/**
 * Fix commits and pull requests named by an OSV record (SPEC fix-commits, part A). Pure code: no requests,
 * the same in Workers and E2B. Sources of a fix:
 * - `affected[].ranges[]` of type GIT: each 40-hex `fixed` event of the range's `repo`;
 * - `references[]`: GitHub, GitLab (any host) and Bitbucket commit links, GitHub PRs and GitLab merge requests.
 * An `INTRODUCED` reference names the commit that added the bug, so it is never a fix.
 */

export const MAX_FIXES = 50;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

const FULL_SHA = /^[0-9a-f]{40}$/i;
const SHA = '([0-9a-f]{7,40})';

const RANK: Record<FixKind, number> = { git_range: 4, ref_fix: 3, ref_web: 2, ref_other: 1, pr: 0 };

export interface FixSkips {
  /**
   * A SHA that is not 40 hex characters: a GIT range `fixed` value, or a short or truncated commit link that no full
   * SHA of the same repo in the record extends. Only full SHAs are stored (SPEC fix-sources-cve, defect 3).
   */
  badSha: number;
  /** A repo URL that could not be normalised. */
  badRepo: number;
  /** A commit link in an INTRODUCED reference. */
  introducedRef: number;
  /** Fixes past MAX_FIXES. */
  overCap: number;
}

export const emptySkips = (): FixSkips => ({ badSha: 0, badRepo: 0, introducedRef: 0, overCap: 0 });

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

const KERNEL_SHORT = new RegExp(`^https?://git\\.kernel\\.org/(stable/c|linus)/${SHA}(?=$|[/?#])`, 'i');
const KERNEL_CGIT = new RegExp(
  `^https?://git\\.kernel\\.org/(pub/scm/[A-Za-z0-9._/-]+?)(?:\\.git)?/commit/?\\?(?:[^#]*&)?id=${SHA}(?=$|[&#])`,
  'i',
);

export interface MatchOptions {
  /** Also match git.kernel.org commit links (CVE records only; OSV extraction stays as #80 shipped it). */
  kernel?: boolean;
}

/** A commit or PR link in a reference url, or null. */
export function matchFixUrl(url: string, opts: MatchOptions = {}): Match | null {
  if (opts.kernel) {
    const k = KERNEL_SHORT.exec(url);
    if (k)
      return withRepo(
        (k[1] as string).toLowerCase() === 'linus' ? KERNEL_MAINLINE_REPO : KERNEL_STABLE_REPO,
        {
          sha: (k[2] as string).toLowerCase(),
        },
      );
    const c = KERNEL_CGIT.exec(url);
    if (c) return withRepo(`https://git.kernel.org/${c[1]}`, { sha: (c[2] as string).toLowerCase() });
  }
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
 * full SHA of the same repo is folded into it; any other short SHA is dropped and counted in `badSha`.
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
      if (!full) {
        skips.badSha += 1;
        continue;
      }
      item = { ...f, sha: full };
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

/**
 * Fix commits and PRs named by a CVE record's CNA container (SPEC fix-sources-cve). Pure code.
 * - `affected[]` with a `repo`: each `versions[]` entry with `versionType: "git"`, `status: "affected"` and a
 *   40-hex `lessThan` gives that commit (kind `git_range`, the CVE-5 form of an OSV GIT range). The entry's
 *   `version` is the commit that introduced the bug and is ignored, as are `lessThanOrEqual` and entries without
 *   `lessThan`.
 * - `references[]` tagged `patch`: a git commit link gives `ref_fix`, a PR or merge request gives `pr`. Untagged
 *   links and non-git patch links give nothing.
 * Same merge and cap as `fixesOf`.
 */
export function cveFixesOf(cna: Obj, skips: FixSkips = emptySkips()): FixRef[] {
  const found: FixRef[] = [];
  for (const entry of Array.isArray(cna.affected) ? cna.affected : []) {
    if (!isObj(entry) || !Array.isArray(entry.versions)) continue;
    const gitFixes = entry.versions.filter(
      (v): v is Obj =>
        isObj(v) && v.versionType === 'git' && v.status === 'affected' && typeof v.lessThan === 'string',
    );
    if (gitFixes.length === 0) continue;
    const repo = typeof entry.repo === 'string' ? normaliseRepo(entry.repo) : null;
    if (!repo) {
      skips.badRepo += 1;
      continue;
    }
    for (const v of gitFixes) {
      const sha = (v.lessThan as string).trim();
      if (!FULL_SHA.test(sha)) {
        skips.badSha += 1;
        continue;
      }
      found.push({ repo, sha: sha.toLowerCase(), kind: 'git_range' });
    }
  }
  found.push(...patchRefs(cna.references));
  return mergeFixes(found, skips);
}

/** Commit and PR links among references whose tags include `patch` (any case): CVE List and NVD alike. */
export function patchRefs(references: unknown): FixRef[] {
  const out: FixRef[] = [];
  for (const ref of Array.isArray(references) ? references : []) {
    if (!isObj(ref) || typeof ref.url !== 'string' || !Array.isArray(ref.tags)) continue;
    if (!ref.tags.some((t) => typeof t === 'string' && t.toLowerCase() === 'patch')) continue;
    const m = matchFixUrl(ref.url.trim(), { kernel: true });
    if (!m) continue;
    if (m.sha !== undefined) out.push({ repo: m.repo, sha: m.sha, kind: 'ref_fix' });
    else if (m.pr !== undefined) out.push({ repo: m.repo, pr: m.pr, kind: 'pr' });
  }
  return out;
}

/** The fixes of patch-tagged references alone, merged and capped (NVD records). */
export function patchFixesOf(references: unknown, skips: FixSkips = emptySkips()): FixRef[] {
  return mergeFixes(patchRefs(references), skips);
}
