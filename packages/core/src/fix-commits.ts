import type { FixKind } from './types';

/**
 * Fix commits (SPEC fix-commits): canonical repository URLs, commit/PR web addresses, and the confidence rules
 * that turn per-record `fix_refs` rows into per-vulnerability `fix_commits` rows. Pure code, shared by the
 * parsers, the loader, the API and the MCP.
 */

const MAX_REPO_LENGTH = 300;
/** A commit is always named by its full 40-hex SHA: a short or truncated one is never stored or served. */
const FULL_SHA_REF = /^[0-9a-f]{40}$/;
const PATH_CHARS = /^[A-Za-z0-9._~/-]+$/;
/** Hosts whose paths are case-insensitive: their repo paths are lower-cased. */
const CASELESS_HOSTS = new Set(['github.com', 'gitlab.com', 'bitbucket.org']);

/** Names that resolve only inside a network (S1, security review): never a public repo, never shown. */
const INTERNAL_HOST =
  /(^|\.)(internal|local|localhost|localdomain|lan|home|corp|intranet|test|invalid|example|onion|arpa|alt)$/;

/**
 * The canonical form of a repository URL: https, lower-case host without `www.`, no trailing `/`, query or
 * fragment. `.git` is dropped only on hosts that serve the repo with or without it (`stripsGitSuffix`); elsewhere
 * (cgit, gitweb, self-hosted git) it is kept, because the stripped URL does not clone there. github.com, gitlab.com
 * and bitbucket.org paths are lower-cased. Null when it cannot be one.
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
  let path = url.pathname.replace(/\/+$/, '');
  if (stripsGitSuffix(host)) path = path.replace(/\.git$/i, '').replace(/\/+$/, '');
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

/** Self-hosted GitLab instances seen in fix data (every `gitlab.*` host is one too): commits at `/-/commit/<sha>`. */
const GITLAB_HOSTS = new Set([
  'gitlab.com',
  '0xacab.org',
  'code.citadel.org',
  'code.videolan.org',
  'code.vtiger.com',
  'edugit.org',
  'foss.heptapod.net',
  'framagit.org',
  'git.drupalcode.org',
  'git.lavasoftware.org',
  'git.lysator.liu.se',
  'git.openldap.org',
  'invent.kde.org',
  'lab.louiz.org',
  'salsa.debian.org',
  'source.denx.de',
]);
/** Gitea and Forgejo instances: commits at `/commit/<sha>`. */
const GITEA_HOSTS = new Set(['codeberg.org', 'git.osgeo.org', 'git.robur.coop', 'git.spip.net', 'gitea.com']);

const isGitLab = (host: string) => GITLAB_HOSTS.has(host) || host.startsWith('gitlab.');
const isGoogleSource = (host: string) => host.endsWith('.googlesource.com');

/**
 * Hosts that serve a repo both with and without `.git` (forges, googlesource, git.kernel.org), so `normaliseRepo`
 * drops it there and the same repo always gets one name. Elsewhere `.git` is part of the clone URL.
 */
export function stripsGitSuffix(host: string): boolean {
  return (
    host === 'github.com' ||
    host === 'bitbucket.org' ||
    host === 'git.kernel.org' ||
    isGitLab(host) ||
    GITEA_HOSTS.has(host) ||
    isGoogleSource(host)
  );
}

/** The repository's name without `.git`: the last path segment, or the path after `prefix`. */
function repoName(path: string, prefix = ''): string | null {
  const bare = path.replace(/\.git$/i, '');
  if (prefix)
    return bare.startsWith(prefix) && bare.length > prefix.length ? bare.slice(prefix.length) : null;
  const name = bare.split('/').filter(Boolean).pop();
  return name ?? null;
}

const gitweb = (base: string, name: string | null, sha: string) =>
  name ? `${base}?p=${name}.git;a=commit;h=${sha}` : null;
const cgit = (base: string, name: string | null, sha: string) =>
  name ? `${base}${name}/commit/?id=${sha}` : null;

/**
 * Commit pages of hosts that are not a forge: cgit or gitweb, each with its own address for a repo. Keyed by host;
 * each takes the repo path (`/git/qemu`, maybe ending in `.git`) and a full SHA.
 */
const COMMIT_PAGES: Record<string, (path: string, sha: string) => string | null> = {
  'anongit.freedesktop.org': (p, sha) => cgit('https://cgit.freedesktop.org/', repoName(p, '/git/'), sha),
  'code.qt.io': (p, sha) =>
    cgit('https://code.qt.io/cgit/', repoName(p, '/') && `${repoName(p, '/')}.git`, sha),
  'git.code.sf.net': (p, sha) => {
    const m = /^\/p\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?$/.exec(p);
    return m ? `https://sourceforge.net/p/${m[1]}/${m[2]}/ci/${sha}/` : null;
  },
  'git.ghostscript.com': (p, sha) => gitweb('https://git.ghostscript.com/', repoName(p), sha),
  'git.gnupg.org': (p, sha) => gitweb('https://git.gnupg.org/cgi-bin/gitweb.cgi', repoName(p), sha),
  'git.libssh.org': (p, sha) =>
    cgit('https://git.libssh.org/', repoName(p, '/') && `${repoName(p, '/')}.git`, sha),
  'git.qemu.org': (p, sha) => gitweb('https://git.qemu.org/', repoName(p), sha),
  'git.savannah.gnu.org': (p, sha) =>
    cgit('https://git.savannah.gnu.org/cgit/', repoName(p) && `${repoName(p)}.git`, sha),
  'gitbox.apache.org': (p, sha) => gitweb('https://gitbox.apache.org/repos/asf', repoName(p), sha),
  'people.freedesktop.org': (p, sha) => cgit('https://cgit.freedesktop.org/', repoName(p, '/'), sha),
  'sourceware.org': (p, sha) => gitweb('https://sourceware.org/git/', repoName(p), sha),
  'thekelleys.org.uk': (p, sha) => gitweb('https://thekelleys.org.uk/gitweb/', repoName(p), sha),
  'w1.fi': (p, sha) => cgit('https://w1.fi/cgit/', repoName(p), sha),
};

/**
 * The web address of a commit or PR, built by MTI (never copied from a source). Null when MTI knows no commit or PR
 * page for the repo's host: such a row is not stored (SPEC fix-sources-cve), so a link never points at a bare repo.
 */
export function fixUrl(repo: string, ref: { sha?: string; pr?: number }): string | null {
  let url: URL;
  try {
    url = new URL(repo);
  } catch {
    return null;
  }
  const host = url.hostname;
  if (ref.sha !== undefined) {
    const sha = ref.sha;
    if (!FULL_SHA_REF.test(sha)) return null;
    if (host === 'github.com') return `${repo}/commit/${sha}`;
    if (host === 'bitbucket.org') return `${repo}/commits/${sha}`;
    if (isGitLab(host)) return `${repo}/-/commit/${sha}`;
    if (GITEA_HOSTS.has(host)) return `${repo}/commit/${sha}`;
    if (isGoogleSource(host)) return `${repo}/+/${sha}`;
    if (host === 'git.kernel.org') {
      if (repo === KERNEL_STABLE_REPO) return `https://git.kernel.org/stable/c/${sha}`;
      if (repo === KERNEL_MAINLINE_REPO) return `https://git.kernel.org/linus/${sha}`;
      return `${repo}.git/commit/?id=${sha}`;
    }
    const page = COMMIT_PAGES[host];
    return page ? page(url.pathname, sha) : null;
  }
  if (ref.pr !== undefined) {
    if (host === 'github.com') return `${repo}/pull/${ref.pr}`;
    if (isGitLab(host)) return `${repo}/-/merge_requests/${ref.pr}`;
  }
  return null;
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
  /**
   * How many distinct CVE ids the record names as its id or aliases (0 for a record with none). Null for a row
   * stored before migration 0007, until the record is parsed again. Guard (a) for advisory gold reads it.
   */
  cves?: number | null;
}

export type FixConfidence = 'high' | 'medium' | 'low';

/**
 * The grade a buyer filters on (SPEC fix-sources-cve, owner decisions of 2026-12-17). Commits only; a PR is never
 * graded. Gold is claimed only at 95% or higher measured precision.
 * - gold: the kernel CNA names the commit as the end of a git range (cna_git in the kernel's trees; 155/155 on
 *   2026-12-17; another CNA's cna_git row is silver until measured on its own). An advisory row
 *   is gold only when ADVISORY_GOLD_CLEARED is true and it passes both guards (see advisoryGuardsPass).
 * - silver: every other row named by a public record that is not measured at 95%: a CVE patch link (patch_ref), and
 *   an advisory `high` row that does not rest on an OSS-Fuzz bisection alone (it measured 56/59 = 94.9% on
 *   2026-12-17, under the bar). `origin` tells the two apart.
 * - null: every other row (advisory medium or low, a bisected-only high row, every PR).
 */
export type FixGrade = 'gold' | 'silver';
export const FIX_GRADES: readonly FixGrade[] = ['gold', 'silver'];

/**
 * Whether advisory rows that pass both guards may be gold. False until a fresh random sample of such rows, drawn
 * after the guards are filled and judged blind by two judges (neither sees the other's reasons), has a 95% Wilson
 * lower bound of at least 95%. Changing it needs a reviewed PR that cites that evidence; the migration that grades
 * stored rows must change with it.
 */
export const ADVISORY_GOLD_CLEARED = false;

/** OSS-Fuzz records: OSV ids `OSV-YYYY-N`, whose GIT range `fixed` commit comes from automated bisection. */
const OSS_FUZZ_ID = /^OSV-\d{4}-\d+$/;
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
  grade: FixGrade | null;
  /** 1 when every record naming the row is an OSS-Fuzz record and one names it by a GIT range (a bisection). */
  bisected: 0 | 1;
  /**
   * Guard (a): 1 when a record that names at most one CVE (so its key is this vulnerability's own) names the commit.
   * 0 when only records naming several CVEs do: OSV can list every CVE of a release as an alias of every advisory of
   * it, and the row is then keyed to the first one, which may not be the CVE the commit fixes.
   */
  own_record: 0 | 1;
  /**
   * Guard (b): 1 when the commit was found in the stored repo, 0 when it was not, null when not checked. Nothing in
   * MTI checks it yet (it costs one guarded GitHub fetch per row); the derive keeps the stored value.
   */
  reachable: 0 | 1 | null;
  evidence: string; // JSON FixEvidence[]
  ecosystems: string; // JSON string[]
  published: string | null;
  first_seen: string;
  changed_at: string;
}

export const MAX_EVIDENCE = 20;
const KIND_RANK: Record<FixKind, number> = { git_range: 4, ref_fix: 3, ref_web: 2, ref_other: 1, pr: 0 };
const PR_REF = /^pr:([1-9]\d{0,8})$/;

/** A repo URL without a trailing `.git`: the key that joins two spellings of one repo. */
const bareRepo = (repo: string) => repo.replace(/\.git$/i, '');

/** The `ref` column for a commit (its SHA) or a PR (`pr:<n>`). */
export function refOf(f: { sha?: string; pr?: number }): string {
  if (f.sha !== undefined) return f.sha;
  if (f.pr !== undefined) return `pr:${f.pr}`;
  throw new Error('fix: neither sha nor pr');
}

/** Splits a `ref` back into a SHA or a PR number; null when it is neither. */
export function parseRef(ref: string): { sha: string } | { pr: number } | null {
  if (FULL_SHA_REF.test(ref)) return { sha: ref };
  const m = PR_REF.exec(ref);
  return m ? { pr: Number(m[1]) } : null;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * One advisory's identity for counting independent records. A GHSA id is one advisory whichever source carried it:
 * GitHub's reviewed database (`github-advisory-db`), the repository advisory it was published from
 * (`github-repo-advisories`) and OSV's mirror (`osv`) all hold the same maintainer text under the same id, so they
 * count once. Any other record is its own source and id.
 */
export function recordIdentity(r: { source: string; source_id: string }): string {
  return /^GHSA-/i.test(r.source_id) ? r.source_id.toUpperCase() : `${r.source}\u0000${r.source_id}`;
}

/**
 * Sources whose fix links come from an advisory's free text rather than a structured references list. Their parser
 * gives `ref_fix` only to a link the text names as the fix; any other link of theirs stays low (evidence
 * `repo-advisory-fix-precision`, 19 Dec 2026: the one-repo rule lifted links named as the origin of the bug).
 */
export const TEXT_LINK_SOURCES: ReadonlySet<string> = new Set(['github-repo-advisories']);

/**
 * The confidence of one (repo, ref) of a vulnerability, from the rows of the row's own origin only
 * (SPEC fix-commits part B, fix-sources-cve):
 * - advisory: high when a GIT range names it, or at least 2 distinct records do (two reference types in one record
 *   are one, and copies of one GHSA in several sources are one: recordIdentity); medium for a commit named by a FIX reference, or when the vulnerability's advisory commits all sit
 *   in one repo and number at most 3 and a record outside TEXT_LINK_SOURCES names it; low otherwise and for every PR;
 * - cna_git: high (the CNA states the commit ends the affected range);
 * - patch_ref: medium for every commit (one tier, "silver": the one-repo split measured no better, owner decision
 *   2026-12-17); low for every PR. Never high.
 */
function confidenceOf(
  origin: FixOrigin,
  rows: readonly FixRefRow[],
  isPr: boolean,
  oneSmallRepo: boolean,
): FixConfidence {
  if (isPr) return 'low';
  if (origin === 'cna_git') return 'high';
  if (origin === 'patch_ref') return 'medium';
  const records = new Set(rows.map(recordIdentity));
  if (rows.some((r) => r.kind === 'git_range') || records.size >= 2) return 'high';
  if (rows.some((r) => r.kind === 'ref_fix')) return 'medium';
  // A link found in free text is medium only when the text names it as the fix (ref_fix), never by the one-repo rule.
  if (oneSmallRepo && rows.some((r) => !TEXT_LINK_SOURCES.has(r.source))) return 'medium';
  return 'low';
}

/** True when only OSS-Fuzz records name the row and one of them by a GIT range: the commit was found by bisection. */
function bisectedOnly(rows: readonly FixRefRow[]): boolean {
  return (
    rows.length > 0 &&
    rows.every((r) => r.source === 'osv' && OSS_FUZZ_ID.test(r.source_id)) &&
    rows.some((r) => r.kind === 'git_range')
  );
}

/** Guard (a) (see FixCommitRow.own_record): some record of the row's own origin names at most one CVE. */
function ownRecordNames(rows: readonly FixRefRow[]): boolean {
  return rows.some((r) => typeof r.cves === 'number' && r.cves <= 1);
}

/** Both guards an advisory row must pass before it can be gold: guard (a) own record, guard (b) reachable. */
export function advisoryGuardsPass(g: { ownRecord: boolean; reachable: 0 | 1 | null }): boolean {
  return g.ownRecord && g.reachable === 1;
}

/**
 * The Linux kernel's trees. Gold is kernel `cna_git` only (owner rule, 2026-12-17: the kernel part measured 155/155):
 * another CNA's git range is silver until it is measured at 95% on its own.
 */
export function isKernelRepo(repo: string): boolean {
  return repo === KERNEL_STABLE_REPO || repo === KERNEL_MAINLINE_REPO;
}

/**
 * The row's grade (see FixGrade). `guards` is needed only for an advisory row, `repo` only for a `cna_git` row
 * (omitted, it is not the kernel's, so the row is silver).
 */
export function gradeOf(
  origin: FixOrigin,
  confidence: FixConfidence,
  isPr: boolean,
  bisected: boolean,
  guards: { ownRecord: boolean; reachable: 0 | 1 | null } = { ownRecord: false, reachable: null },
  repo = '',
): FixGrade | null {
  if (isPr) return null;
  if (origin === 'cna_git') return isKernelRepo(repo) ? 'gold' : 'silver';
  if (origin === 'patch_ref') return 'silver';
  if (confidence !== 'high' || bisected) return null;
  return ADVISORY_GOLD_CLEARED && advisoryGuardsPass(guards) ? 'gold' : 'silver';
}

const CONTENT: readonly (keyof FixCommitRow)[] = [
  'origin',
  'grade',
  'bisected',
  'own_record',
  'reachable',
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
    // One repo named with and without `.git` is one repo: the spelling with `.git` is kept (where a host needs it to
    // clone, normaliseRepo keeps it; review finding 3).
    const k = `${bareRepo(r.repo)} ${r.ref}`;
    const g = groups.get(k) ?? { repo: r.repo, ref: r.ref, rows: [] };
    if (r.repo.endsWith('.git')) g.repo = r.repo;
    g.rows.push(r);
    groups.set(k, g);
  }
  // No known commit page for the host: the row is not stored, so a bare repo link is never served (and a stored row
  // of that kind is deleted below).
  for (const [k, g] of groups)
    if (fixUrl(g.repo, parseRef(g.ref) as { sha: string } | { pr: number }) === null) groups.delete(k);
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

  const storedBy = new Map<string, FixCommitRow[]>();
  for (const s of stored) {
    const k = `${bareRepo(s.repo)} ${s.ref}`;
    storedBy.set(k, [...(storedBy.get(k) ?? []), s]);
  }
  const plan: FixCommitPlan = { upserts: [], deletes: [] };
  for (const [k, g] of groups) {
    const parsed = parseRef(g.ref) as { sha: string } | { pr: number };
    const isPr = 'pr' in parsed;
    const url = fixUrl(g.repo, parsed) as string;
    const origin = originOfGroup(g);
    const own = ownRows(g, origin);
    const confidence = confidenceOf(origin, own, isPr, oneSmallRepoOf.get(origin) === true);
    const bisected = origin === 'advisory' && bisectedOnly(own);
    const ownRecord = origin === 'advisory' && ownRecordNames(own);
    const evidence: FixEvidence[] = g.rows
      .map((r) => ({ source: r.source, sourceId: r.source_id, kind: r.kind }))
      .sort(
        (a, b) =>
          KIND_RANK[b.kind] - KIND_RANK[a.kind] || cmp(a.source, b.source) || cmp(a.sourceId, b.sourceId),
      )
      .slice(0, MAX_EVIDENCE);
    const ecosystems = [...new Set(g.rows.flatMap((r) => (r.ecosystem ? [r.ecosystem] : [])))].sort(cmp);
    const dates = g.rows.flatMap((r) => (r.published ? [r.published] : [])).sort(cmp);
    const olds = storedBy.get(k) ?? [];
    // The stored row under the same spelling; first_seen is the earliest of any spelling stored.
    const prev = olds.find((o) => o.repo === g.repo);
    // Guard (b) is not derived from fix_refs: the stored value is kept (null for a new row).
    const reachable = isPr ? null : prev?.reachable === 0 || prev?.reachable === 1 ? prev.reachable : null;
    const firstSeen = olds.map((o) => o.first_seen).sort(cmp)[0];
    const row: FixCommitRow = {
      vuln_key: vulnKey,
      repo: g.repo,
      ref: g.ref,
      sha: isPr ? null : (parsed as { sha: string }).sha,
      pr: isPr ? (parsed as { pr: number }).pr : null,
      url,
      origin,
      confidence,
      grade: gradeOf(origin, confidence, isPr, bisected, { ownRecord, reachable }, g.repo),
      bisected: bisected ? 1 : 0,
      own_record: ownRecord ? 1 : 0,
      reachable,
      evidence: JSON.stringify(evidence),
      ecosystems: JSON.stringify(ecosystems),
      published: dates[0] ?? null,
      first_seen: firstSeen ?? now,
      changed_at: now,
    };
    if (prev && CONTENT.every((c) => (prev[c] ?? null) === (row[c] ?? null))) continue;
    plan.upserts.push(row);
  }
  for (const s of stored) {
    const g = groups.get(`${bareRepo(s.repo)} ${s.ref}`);
    if (!g || g.repo !== s.repo) plan.deletes.push({ vuln_key: s.vuln_key, repo: s.repo, ref: s.ref });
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
