import type { FixKind } from './types';

/**
 * Fix commits (SPEC fix-commits): canonical repository URLs, commit/PR web addresses, and the confidence rules
 * that turn per-record `fix_refs` rows into per-vulnerability `fix_commits` rows. Pure code, shared by the
 * parsers, the loader, the API and the MCP.
 */

const MAX_REPO_LENGTH = 300;
const PATH_CHARS = /^[A-Za-z0-9._~/-]+$/;
/** Hosts whose paths are case-insensitive: their repo paths are lower-cased. */
const CASELESS_HOSTS = new Set(['github.com', 'gitlab.com', 'bitbucket.org']);

/** Names that resolve only inside a network (S1, security review): never a public repo, never shown. */
const INTERNAL_HOST =
  /(^|\.)(internal|local|localhost|localdomain|lan|home|corp|intranet|test|invalid|example|onion|arpa|alt)$/;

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
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host) || INTERNAL_HOST.test(host)) return null;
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

/** The kernel's stable and mainline trees, as `normaliseRepo` writes them. */
export const KERNEL_STABLE_REPO = 'https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux';
export const KERNEL_MAINLINE_REPO = 'https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux';

/** The web address of a commit or PR, built by MTI (never copied from a source). */
export function fixUrl(repo: string, ref: { sha?: string; pr?: number }): string {
  const host = new URL(repo).hostname;
  const gitlab = host === 'gitlab.com' || host.startsWith('gitlab.');
  if (ref.sha !== undefined) {
    if (host === 'github.com') return `${repo}/commit/${ref.sha}`;
    if (host === 'bitbucket.org') return `${repo}/commits/${ref.sha}`;
    if (gitlab) return `${repo}/-/commit/${ref.sha}`;
    if (host === 'git.kernel.org') {
      if (repo === KERNEL_STABLE_REPO) return `https://git.kernel.org/stable/c/${ref.sha}`;
      if (repo === KERNEL_MAINLINE_REPO) return `https://git.kernel.org/linus/${ref.sha}`;
      return `${repo}.git/commit/?id=${ref.sha}`;
    }
    return repo;
  }
  if (ref.pr !== undefined) {
    if (host === 'github.com') return `${repo}/pull/${ref.pr}`;
    if (gitlab) return `${repo}/-/merge_requests/${ref.pr}`;
  }
  return repo;
}

/**
 * Where a fix row's evidence comes from (SPEC fix-sources-cve). Each origin has its own confidence rule, and a
 * row's confidence is computed from its own origin's evidence only, so a new origin never raises an old row.
 * - advisory: an OSV or GitHub Advisory record;
 * - cna_git: a CVE record's CNA container names the commit as the end of a `versionType: "git"` range;
 * - patch_ref: a reference tagged as a patch (CVE List `patch`, NVD `Patch`) that is a git commit or PR link.
 */
export type FixOrigin = 'advisory' | 'cna_git' | 'patch_ref';
/** Strongest first: a row named by several origins belongs to the first. */
export const FIX_ORIGINS: readonly FixOrigin[] = ['advisory', 'cna_git', 'patch_ref'];
/** Sources whose records are CVE records (CVE List, NVD) rather than advisories. */
export const CVE_FIX_SOURCES: ReadonlySet<string> = new Set(['cve-list', 'nvd']);

/** The origin of one `fix_refs` row. */
export function originOf(source: string, kind: FixKind): FixOrigin {
  if (!CVE_FIX_SOURCES.has(source)) return 'advisory';
  return kind === 'git_range' ? 'cna_git' : 'patch_ref';
}

/** A `fix_refs` row: one record naming one commit or PR. */
export interface FixRefRow {
  source: string;
  source_id: string;
  repo: string;
  ref: string;
  vuln_key: string;
  kind: FixKind;
  ecosystem: string | null;
  published: string | null;
  record_modified: string;
}

export type FixConfidence = 'high' | 'medium' | 'low';
export const FIX_CONFIDENCES: readonly FixConfidence[] = ['high', 'medium', 'low'];
const CONFIDENCE_RANK: Record<FixConfidence, number> = { high: 2, medium: 1, low: 0 };

/** At least `min`: high >= medium >= low. */
export function atLeast(c: FixConfidence, min: FixConfidence): boolean {
  return CONFIDENCE_RANK[c] >= CONFIDENCE_RANK[min];
}

export interface FixEvidence {
  source: string;
  sourceId: string;
  kind: FixKind;
}

/** A `fix_commits` row: one vulnerability, one commit or PR. */
export interface FixCommitRow {
  vuln_key: string;
  repo: string;
  ref: string;
  sha: string | null;
  pr: number | null;
  url: string;
  origin: FixOrigin;
  confidence: FixConfidence;
  evidence: string; // JSON FixEvidence[]
  ecosystems: string; // JSON string[]
  published: string | null;
  first_seen: string;
  changed_at: string;
}

export const MAX_EVIDENCE = 20;
const KIND_RANK: Record<FixKind, number> = { git_range: 4, ref_fix: 3, ref_web: 2, ref_other: 1, pr: 0 };
const PR_REF = /^pr:([1-9]\d{0,8})$/;
const SHA_REF = /^[0-9a-f]{7,40}$/;

/** The `ref` column for a commit (its SHA) or a PR (`pr:<n>`). */
export function refOf(f: { sha?: string; pr?: number }): string {
  if (f.sha !== undefined) return f.sha;
  if (f.pr !== undefined) return `pr:${f.pr}`;
  throw new Error('fix: neither sha nor pr');
}

/** Splits a `ref` back into a SHA or a PR number; null when it is neither. */
export function parseRef(ref: string): { sha: string } | { pr: number } | null {
  if (SHA_REF.test(ref)) return { sha: ref };
  const m = PR_REF.exec(ref);
  return m ? { pr: Number(m[1]) } : null;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The confidence of one (repo, ref) of a vulnerability, from the rows of the row's own origin only
 * (SPEC fix-commits part B, fix-sources-cve):
 * - advisory: high when a GIT range names it, or at least 2 distinct records do (two reference types in one record
 *   are one); medium for a commit named by a FIX reference, or when the vulnerability's advisory commits all sit
 *   in one repo and number at most 3; low otherwise and for every PR;
 * - cna_git: high (the CNA states the commit ends the affected range);
 * - patch_ref: medium for a commit when the vulnerability's patch_ref commits sit in one repo and number at most
 *   3; low otherwise and for every PR. Never high.
 */
function confidenceOf(
  origin: FixOrigin,
  rows: readonly FixRefRow[],
  isPr: boolean,
  oneSmallRepo: boolean,
): FixConfidence {
  if (isPr) return 'low';
  if (origin === 'cna_git') return 'high';
  if (origin === 'patch_ref') return oneSmallRepo ? 'medium' : 'low';
  const records = new Set(rows.map((r) => `${r.source}\u0000${r.source_id}`));
  if (rows.some((r) => r.kind === 'git_range') || records.size >= 2) return 'high';
  if (rows.some((r) => r.kind === 'ref_fix') || oneSmallRepo) return 'medium';
  return 'low';
}

const CONTENT: readonly (keyof FixCommitRow)[] = [
  'origin',
  'sha',
  'pr',
  'url',
  'confidence',
  'evidence',
  'ecosystems',
  'published',
];

export interface FixCommitPlan {
  upserts: FixCommitRow[];
  deletes: Pick<FixCommitRow, 'vuln_key' | 'repo' | 'ref'>[];
}

/**
 * The `fix_commits` rows of one vulnerability from all its `fix_refs` rows, as writes against the stored rows:
 * upserts for new or changed rows (first_seen kept from the stored row), deletes for rows no record names now.
 * Rows with an unusable repo or ref are ignored.
 */
export function deriveFixCommits(
  vulnKey: string,
  refs: readonly FixRefRow[],
  stored: readonly FixCommitRow[],
  now: string,
): FixCommitPlan {
  const groups = new Map<string, { repo: string; ref: string; rows: FixRefRow[] }>();
  for (const r of refs) {
    if (r.vuln_key !== vulnKey || normaliseRepo(r.repo) !== r.repo || !parseRef(r.ref)) continue;
    const k = `${r.repo} ${r.ref}`;
    const g = groups.get(k) ?? { repo: r.repo, ref: r.ref, rows: [] };
    g.rows.push(r);
    groups.set(k, g);
  }
  // Each (repo, ref) belongs to its strongest origin; its confidence uses that origin's rows only.
  const originOfGroup = (g: { rows: FixRefRow[] }): FixOrigin =>
    FIX_ORIGINS.find((o) => g.rows.some((r) => originOf(r.source, r.kind) === o)) as FixOrigin;
  const ownRows = (g: { rows: FixRefRow[] }, o: FixOrigin) =>
    g.rows.filter((r) => originOf(r.source, r.kind) === o);
  const oneSmallRepoOf = new Map<FixOrigin, boolean>();
  for (const o of FIX_ORIGINS) {
    const commits = [...groups.values()].filter(
      (g) => !g.ref.startsWith('pr:') && g.rows.some((r) => originOf(r.source, r.kind) === o),
    );
    oneSmallRepoOf.set(
      o,
      commits.length > 0 && commits.length <= 3 && new Set(commits.map((g) => g.repo)).size === 1,
    );
  }

  const storedBy = new Map(stored.map((s) => [`${s.repo} ${s.ref}`, s]));
  const plan: FixCommitPlan = { upserts: [], deletes: [] };
  for (const [k, g] of groups) {
    const parsed = parseRef(g.ref) as { sha: string } | { pr: number };
    const isPr = 'pr' in parsed;
    const origin = originOfGroup(g);
    const evidence: FixEvidence[] = g.rows
      .map((r) => ({ source: r.source, sourceId: r.source_id, kind: r.kind }))
      .sort(
        (a, b) =>
          KIND_RANK[b.kind] - KIND_RANK[a.kind] || cmp(a.source, b.source) || cmp(a.sourceId, b.sourceId),
      )
      .slice(0, MAX_EVIDENCE);
    const ecosystems = [...new Set(g.rows.flatMap((r) => (r.ecosystem ? [r.ecosystem] : [])))].sort(cmp);
    const dates = g.rows.flatMap((r) => (r.published ? [r.published] : [])).sort(cmp);
    const prev = storedBy.get(k);
    const row: FixCommitRow = {
      vuln_key: vulnKey,
      repo: g.repo,
      ref: g.ref,
      sha: isPr ? null : (parsed as { sha: string }).sha,
      pr: isPr ? (parsed as { pr: number }).pr : null,
      url: fixUrl(g.repo, parsed),
      origin,
      confidence: confidenceOf(origin, ownRows(g, origin), isPr, oneSmallRepoOf.get(origin) === true),
      evidence: JSON.stringify(evidence),
      ecosystems: JSON.stringify(ecosystems),
      published: dates[0] ?? null,
      first_seen: prev?.first_seen ?? now,
      changed_at: now,
    };
    if (prev && CONTENT.every((c) => (prev[c] ?? null) === (row[c] ?? null))) continue;
    plan.upserts.push(row);
  }
  for (const s of stored) {
    if (!groups.has(`${s.repo} ${s.ref}`))
      plan.deletes.push({ vuln_key: s.vuln_key, repo: s.repo, ref: s.ref });
  }
  return plan;
}

/** Parses a stored `evidence` column; [] for anything malformed. */
export function readEvidence(raw: unknown): FixEvidence[] {
  if (typeof raw !== 'string') return [];
  try {
    const v: unknown = JSON.parse(raw);
    if (!Array.isArray(v)) return [];
    return v.flatMap((e) => {
      if (typeof e !== 'object' || e === null) return [];
      const o = e as Record<string, unknown>;
      if (
        typeof o.source !== 'string' ||
        typeof o.sourceId !== 'string' ||
        !((o.kind as string) in KIND_RANK)
      )
        return [];
      return [{ source: o.source, sourceId: o.sourceId, kind: o.kind as FixKind }];
    });
  } catch {
    return [];
  }
}
