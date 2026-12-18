import { isOwnerRepo, namesOwnCommit, ownRepoPrs, textUrls } from '@ti/core/advisory-text';
import type { Cursor } from '@ti/core/types';
import { PatternError } from './errors';
import { type HttpResult, request } from './http';
import { buildReceipt, type ReceiptPart } from './receipt';
import { MAX_ITEMS_PER_STEP, type PatternContext, type PatternResult, type RawItem } from './types';
import { parseJson, pullBlock, tryJsonObject } from './util';

/**
 * Published repository security advisories of a watchlist of GitHub repos (`pull.repoAdvisories`). A repository
 * advisory that GitHub has not reviewed is not in the global advisory database (`GET /advisories/{ghsa}` answers
 * 404) nor in `github/advisory-database`, so each repo is asked: `GET /repos/{repo}/security-advisories`, oldest
 * update first, with the token, through the GitHub guard.
 *
 * Paging uses GitHub's own cursor (`after`, from the `Link` header), which names a position by (updated_at, id), so
 * an advisory updated during a pass moves to the end and is read again rather than shifting a page and being missed.
 * The cursor keeps, per repo, the `after` value of the page it last read and the newest (updated_at, ghsa_id) handed
 * on; a page is read again from its start and what was handed on is skipped. A step reads up to REPOS_PER_STEP repos
 * and hands on at most MAX_ITEMS_PER_STEP advisories, so a repo with more resumes where it stopped.
 *
 * An advisory that names a PR in its own repo but no full-SHA commit there gets the merge commit of up to
 * PRS_PER_ADVISORY such PRs (`GET /repos/{repo}/pulls/{n}`), as `prMerges`.
 *
 * Cost, measured on 18 Dec 2026 over 225 repos and 3,922 advisories of 2024 on: a first pass is about 316 list pages
 * and 733 PR reads; after that, about one list request per repo per pass plus a PR read or two per new advisory.
 */

const API = 'https://api.github.com';
const ACCEPT = 'application/vnd.github+json';
export const REPOS_PER_STEP = 10;
export const PAGE = 30;
/** Pages read from one repo in one step. */
export const MAX_PAGES = 10;
export const PRS_PER_ADVISORY = 3;
export const MAX_PR_READS_PER_STEP = 10;
const GHSA = /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/;
const FULL_SHA = /^[0-9a-f]{40}$/i;
/** GitHub's `after` cursor: base64, URL-encoded as the Link header sends it. */
const AFTER = /^[A-Za-z0-9%_=+/-]{1,256}$/;

/** The fields of a repository advisory this pattern reads. The parser reads the rest. */
export interface RepoAdvisory {
  ghsa_id: string;
  updated_at: string;
  published_at?: string | null;
  description?: string | null;
  [k: string]: unknown;
}

/** One item: the repo it was listed in, the advisory as GitHub sent it, and the merge commits of PRs it names. */
export interface RepoAdvisoryItem {
  repo: string;
  advisory: RepoAdvisory;
  prMerges?: Array<{ pr: number; sha: string }>;
}

interface RepoState {
  /** The `after` value the repo's current page was read with ('' for the first page). */
  c: string;
  /** `<updated_at> <ghsa_id>` of the newest advisory handed on. */
  m: string;
}

interface State {
  /** Index into `repos` of the repo the current pass is at. */
  at: number;
  /** Per lower-cased repo. */
  r: Record<string, RepoState>;
}

const auth = { credential: 'github' as const, header: 'authorization', scheme: 'Bearer' };

function readState(cursor: Cursor | null): State {
  const o = cursor ? tryJsonObject(cursor.value) : null;
  if (!o || Array.isArray(o)) return { at: 0, r: {} };
  const r: Record<string, RepoState> = {};
  if (typeof o.r === 'object' && o.r !== null && !Array.isArray(o.r))
    for (const [k, v] of Object.entries(o.r)) {
      if (typeof v !== 'object' || v === null) continue;
      const { c, m } = v as Record<string, unknown>;
      if (typeof m !== 'string') continue;
      r[k] = { c: typeof c === 'string' && AFTER.test(c) ? c : '', m };
    }
  const at = Number(o.at);
  return { at: Number.isSafeInteger(at) && at >= 0 ? at : 0, r };
}

/** The `after` value of the Link header's `next` page, or null on the last page. */
function nextAfter(link: string | null): string | null {
  const m = /<([^>]+)>;\s*rel="next"/.exec(link ?? '');
  if (!m) return null;
  try {
    const after = new URL(m[1] as string).searchParams.get('after');
    // Kept URL-encoded, as it is sent back.
    return after && AFTER.test(encodeURIComponent(after)) ? encodeURIComponent(after) : null;
  } catch {
    return null;
  }
}

const markOf = (a: RepoAdvisory): string => `${a.updated_at} ${a.ghsa_id}`;

function config(ctx: PatternContext) {
  const c = pullBlock(ctx, 'repoAdvisories');
  if (!Array.isArray(c.repos) || c.repos.some((r) => typeof r !== 'string' || !isOwnerRepo(r)))
    throw new PatternError('pull.repoAdvisories.repos must be owner/name strings', 'not-configured');
  return { repos: c.repos, since: c.since ?? '' };
}

/** No cheap check covers a whole watchlist: the step itself reads only what changed. */
export async function check(ctx: PatternContext): Promise<'unchanged' | 'changed'> {
  config(ctx);
  return 'changed';
}

/** A repo GitHub will not list (gone, private, blocked): skipped this pass, not an error for the source. */
const repoRefused = (err: unknown) =>
  err instanceof PatternError && err.code === 'http' && [404, 410, 451].includes(err.status ?? 0);

function validAdvisory(a: unknown): a is RepoAdvisory {
  if (typeof a !== 'object' || a === null) return false;
  const r = a as RepoAdvisory;
  return typeof r.ghsa_id === 'string' && GHSA.test(r.ghsa_id) && typeof r.updated_at === 'string';
}

/** One page of the repo's advisories, oldest update first, after GitHub cursor `after`. Null: the repo is not listed. */
async function readPage(
  ctx: PatternContext,
  repo: string,
  after: string,
  parts: ReceiptPart[],
): Promise<{ list: RepoAdvisory[]; next: string | null } | null> {
  const url = `${API}/repos/${repo}/security-advisories?state=published&sort=updated&direction=asc&per_page=${PAGE}${after ? `&after=${after}` : ''}`;
  let res: HttpResult;
  try {
    res = await request(ctx, url, { accept: ACCEPT, auth });
  } catch (err) {
    if (repoRefused(err)) {
      ctx.log('repo-advisories: repo not listed', { repo, status: (err as PatternError).status });
      return null;
    }
    throw err;
  }
  parts.push({ url, status: res.status, contentType: res.headers.get('content-type') ?? '', body: res.text });
  const list = parseJson<unknown>(res.text, 'repository advisories');
  if (!Array.isArray(list)) throw new PatternError('repository advisories: not a list', 'format');
  return { list: list.filter(validAdvisory), next: nextAfter(res.headers.get('link')) };
}

/** Own-repo PRs to read for an advisory: none when its text already names a commit in its own repo. */
function prsToRead(repo: string, a: RepoAdvisory): number[] {
  const text = typeof a.description === 'string' ? a.description : '';
  if (namesOwnCommit(textUrls(text), repo)) return [];
  return ownRepoPrs(text, repo).slice(0, PRS_PER_ADVISORY);
}

async function mergeOf(
  ctx: PatternContext,
  repo: string,
  pr: number,
  parts: ReceiptPart[],
): Promise<string | null> {
  const url = `${API}/repos/${repo}/pulls/${pr}`;
  let res: HttpResult;
  try {
    res = await request(ctx, url, { accept: ACCEPT, auth });
  } catch (err) {
    // An issue number, a deleted PR: no merge commit.
    if (repoRefused(err)) return null;
    throw err;
  }
  const doc = tryJsonObject(res.text);
  const merged = doc && typeof doc.merged_at === 'string' && doc.merged_at !== '';
  const sha = doc && typeof doc.merge_commit_sha === 'string' ? doc.merge_commit_sha.toLowerCase() : '';
  // Only the fields used are kept in the receipt: a PR answer carries its whole body and user objects.
  parts.push({
    url,
    status: res.status,
    contentType: 'application/json',
    body: JSON.stringify({ number: pr, merged_at: doc?.merged_at ?? null, merge_commit_sha: sha || null }),
  });
  return merged && FULL_SHA.test(sha) ? sha : null;
}

export async function fetch(ctx: PatternContext): Promise<PatternResult> {
  const { repos, since } = config(ctx);
  const state = readState(ctx.cursor);
  let at = state.at < repos.length ? state.at : 0;
  const r = { ...state.r };
  const items: RawItem[] = [];
  const parts: ReceiptPart[] = [];
  let prReads = 0;
  let read = 0;
  let stopped = false;

  while (at < repos.length && read < REPOS_PER_STEP && !stopped) {
    const repo = repos[at] as string;
    const key = repo.toLowerCase();
    const rs: RepoState = { ...(r[key] ?? { c: '', m: '' }) };
    read++;
    for (let page = 0; page < MAX_PAGES && !stopped; page++) {
      const got = await readPage(ctx, repo, rs.c, parts);
      if (!got) break;
      for (const a of got.list) {
        if (markOf(a) <= rs.m) continue;
        if (items.length >= MAX_ITEMS_PER_STEP) {
          stopped = true;
          break;
        }
        const published = typeof a.published_at === 'string' ? a.published_at : '';
        if (!since || published >= since) {
          const prs = prsToRead(repo, a);
          if (prReads + prs.length > MAX_PR_READS_PER_STEP) {
            stopped = true;
            break;
          }
          const prMerges: Array<{ pr: number; sha: string }> = [];
          for (const pr of prs) {
            prReads++;
            const sha = await mergeOf(ctx, repo, pr, parts);
            if (sha) prMerges.push({ pr, sha });
          }
          const body: RepoAdvisoryItem = { repo, advisory: a, ...(prMerges.length ? { prMerges } : {}) };
          items.push({ id: a.ghsa_id, body });
        }
        rs.m = markOf(a);
      }
      // A page read to its end moves the repo to the next page; the last page is read again next pass.
      if (stopped || got.next === null) break;
      rs.c = got.next;
    }
    r[key] = rs;
    if (!stopped) at++;
  }

  const passDone = at >= repos.length;
  const nextCursor: Cursor = { kind: 'version', value: JSON.stringify({ at: passDone ? 0 : at, r }) };
  return { items, receipt: buildReceipt(ctx, parts), nextCursor, more: !passDone };
}
