import { gitArchiveUrl } from '@ti/core/git-archive';
import type { Cursor } from '@ti/core/types';
import { PatternError } from './errors';
import { type HttpResult, request } from './http';
import { buildReceipt, type ReceiptPart } from './receipt';
import { MAX_ITEMS_PER_STEP, type PatternContext, type PatternResult, type RawItem } from './types';
import {
  fillTemplate,
  globToRegExp,
  heavyResult,
  jobKind,
  mapUntilTooLarge,
  parseJson,
  pullBlock,
  reasonOf,
  tryJsonObject,
  unchanged,
} from './util';

export interface GitFile {
  path: string;
  status: 'added' | 'modified' | 'removed' | 'renamed';
  previousPath?: string;
  text: string | null;
}

/** Only data files are requested. Exploit and PoC code (.py, .rb, .c ...) never is. */
const DATA_EXTENSIONS = new Set(['json', 'csv', 'md', 'xml', 'yaml', 'yml', 'txt']);
/** GitHub's compare lists at most this many files. */
const COMPARE_FILE_CAP = 300;
const COMPARE_PAGE = 100;
/**
 * The commit API lists one commit's files, with their patches, this many to a page. 50 keeps a page of patches well
 * under the 5 MiB a Worker reads.
 */
const COMMIT_PAGE = 50;
/**
 * The commit API lists at most 3,000 files of a commit, so its list can be cut there: 60 pages of 50. A list that
 * reaches the 60th page (2,951 files or more) cannot be told apart from a cut one, so such a commit goes to the
 * archive. Reading stops at COMMIT_MAX_PAGES - 1 pages (2,950 files).
 */
const COMMIT_MAX_PAGES = 60;
const COMMIT_MAX_FILES = (COMMIT_MAX_PAGES - 1) * COMMIT_PAGE;
const API = 'https://api.github.com';
const RAW = 'https://raw.githubusercontent.com';

interface Mid {
  base: string;
  head: string;
  done: number;
  tip: boolean;
  /**
   * `base...head` is one commit with more files than compare lists (COMPARE_FILE_CAP): its files are paged from
   * the commit API (commitStep) and `done` counts positions in that list, not allowed files.
   */
  commit?: true;
}

interface CompareFile {
  filename: string;
  status: string;
  previous_filename?: string;
}
interface Compare {
  status: string;
  total_commits?: number;
  commits?: Array<{ sha: string }>;
  files?: CompareFile[];
}

const WARNED = new WeakSet<PatternContext>();

function auth(ctx: PatternContext) {
  if (!ctx.credentials?.github && !WARNED.has(ctx)) {
    WARNED.add(ctx);
    ctx.log('no github credential: unauthenticated, 60 requests an hour per IP');
  }
  return { credential: 'github' as const, header: 'authorization', scheme: 'Bearer' };
}

function config(ctx: PatternContext) {
  const g = pullBlock(ctx, 'git');
  if (!/^[\w.-]+\/[\w.-]+$/.test(g.repo))
    throw new PatternError('pull.git.repo must be owner/name', 'not-configured');
  return { repo: g.repo, branch: g.branch ?? 'main', include: g.include.map(globToRegExp) };
}

function readMid(cursor: Cursor | null): Mid | null {
  if (!cursor) return null;
  const o = tryJsonObject(cursor.value);
  if (!o || typeof o.base !== 'string' || typeof o.head !== 'string') return null;
  return {
    base: o.base,
    head: o.head,
    done: Number(o.done) || 0,
    tip: o.tip !== false,
    ...(o.commit === true ? { commit: true as const } : {}),
  };
}

const midCursor = (m: Mid): Cursor => ({ kind: 'commit', value: JSON.stringify(m) });
const settled = (sha: string): Cursor => ({ kind: 'commit', value: sha });

async function headSha(
  ctx: PatternContext,
  repo: string,
  branch: string,
  validator?: string,
): Promise<HttpResult> {
  const url = fillTemplate(`${API}/repos/${repo}/commits/{branch}`, { branch });
  return request(ctx, url, {
    accept: 'application/vnd.github.sha',
    validator: validator ?? null,
    auth: auth(ctx),
  });
}

const archive = gitArchiveUrl;

export async function check(ctx: PatternContext): Promise<'unchanged' | 'changed'> {
  const { repo, branch } = config(ctx);
  if (!ctx.cursor || readMid(ctx.cursor)) return 'changed';
  const sha = ctx.cursor.value;
  const res = await headSha(ctx, repo, branch, `"${sha}"`);
  if (res.notModified || res.text.trim() === sha) return 'unchanged';
  return 'changed';
}

export async function fetch(ctx: PatternContext): Promise<PatternResult> {
  const cfg = config(ctx);
  const { repo, branch } = cfg;
  const mid = readMid(ctx.cursor);

  let base: string | null;
  let head: string;
  let done = 0;
  let tip = true;
  if (mid && mid.head !== mid.base) {
    ({ base, head, done, tip } = mid);
    if (mid.commit) return commitStep(ctx, cfg, base, head, done, tip);
  } else {
    base = mid ? mid.base : (ctx.cursor?.value ?? null);
    const res = await headSha(ctx, repo, branch, base ? `"${base}"` : undefined);
    if (res.notModified) return unchanged(ctx);
    head = res.text.trim();
    if (!/^[0-9a-f]{40}$/i.test(head)) throw new PatternError('unexpected commit response', 'format');
    if (head === base) return unchanged(ctx);
  }

  // No history is pulled in a Worker.
  if (base === null)
    return heavyResult(ctx, settled(head), {
      kind: 'first-load',
      url: archive(repo, head),
      reason: reasonOf(null, head),
    });

  if (ctx.source.heavy)
    return heavyResult(ctx, settled(head), {
      kind: jobKind(ctx),
      url: archive(repo, head),
      reason: reasonOf(base, head),
    });

  let cmp = await compare(ctx, repo, base, head);
  if (cmp === 'missing' || cmp.status === 'diverged')
    return heavyResult(ctx, settled(head), {
      kind: 'first-load',
      url: archive(repo, head),
      reason: reasonOf(base, head),
    });

  if ((cmp.files?.length ?? 0) >= COMPARE_FILE_CAP) {
    // Narrow to the first commit after base.
    const first = cmp.commits?.[0]?.sha;
    if (first && first !== head) {
      head = first;
      tip = false;
      done = 0;
      const narrowed = await compare(ctx, repo, base, head);
      if (narrowed === 'missing' || narrowed.status === 'diverged')
        return heavyResult(ctx, settled(head), {
          kind: 'first-load',
          url: archive(repo, head),
          reason: reasonOf(base, head),
        });
      cmp = narrowed;
    }
    // One commit with more files than compare lists: page them from the commit API and read each through the
    // contents API, in the Worker, through the GitHub guard. Until 19 Dec 2026 this handed E2B the whole repo's
    // archive (cvelistV5: 230.6 MB from anonymous codeload), which got a 429 on staging at 03:00 on 18 Dec.
    if ((cmp.files?.length ?? 0) >= COMPARE_FILE_CAP) return commitStep(ctx, cfg, base, head, 0, tip);
  }

  const allowed = (cmp.files ?? [])
    .filter((f) => {
      const ext = f.filename.split('.').pop()?.toLowerCase() ?? '';
      return DATA_EXTENSIONS.has(ext) && cfg.include.some((re) => re.test(f.filename));
    })
    .filter((f) => f.status !== 'unchanged');
  const window = allowed.slice(done, done + MAX_ITEMS_PER_STEP);

  const read = await readFiles(ctx, repo, head, window, `${API}/repos/${repo}/compare/${base}...${head}`);
  if (read.oversize) {
    // A single file over the limit: the job handles it, and the cursor moves past it.
    return heavyResult(ctx, advance(base, head, done + 1, tip, allowed.length), read.oversize);
  }
  const { items, parts, count } = read;

  const nextDone = done + count;
  const nextCursor = advance(base, head, nextDone, tip, allowed.length);
  return {
    items,
    receipt: buildReceipt(ctx, parts),
    nextCursor,
    // A mid-run cursor (more files, or a narrowed range that resumes) means call again.
    more: nextCursor.value.startsWith('{'),
  };
}

type HeavyRequest = Parameters<typeof heavyResult>[2];

/**
 * Reads `window` (in order) at `head`: a removed file has no text, every other one is read through `request`
 * (the contents API when a token is held). Stops at the step's byte budget. A first file over the size limit
 * comes back as `oversize`, the big-file request for it. `listUrl` names the listing in the receipt.
 */
async function readFiles(
  ctx: PatternContext,
  repo: string,
  head: string,
  window: readonly CompareFile[],
  listUrl: string,
): Promise<{ items: RawItem[]; parts: ReceiptPart[]; count: number; oversize: HeavyRequest | null }> {
  const downloaded = await mapUntilTooLarge(
    window,
    async (f) => {
      const status =
        f.status === 'removed'
          ? 'removed'
          : f.status === 'added'
            ? 'added'
            : f.status === 'renamed'
              ? 'renamed'
              : 'modified';
      const file: GitFile = { path: f.filename, status, text: null };
      if (status === 'renamed' && f.previous_filename) file.previousPath = f.previous_filename;
      if (status === 'removed') return { file, part: null, bytes: 0 };
      const url = fillTemplate(`${RAW}/${repo}/${head}/{path}`, { path: f.filename });
      try {
        const res = await request(ctx, url);
        file.text = res.text;
        return {
          file,
          bytes: res.bytes,
          part: {
            url,
            status: res.status,
            contentType: res.headers.get('content-type') ?? '',
            body: res.text,
          },
        };
      } catch (err) {
        if (err instanceof PatternError && err.code === 'http' && (err.status === 404 || err.status === 410))
          return { file, part: null, bytes: 0 };
        throw err;
      }
    },
    (r) => r.bytes,
  );

  const count = downloaded.done.length;
  if (downloaded.big !== null && count === 0) {
    const f = window[0] as CompareFile;
    return {
      items: [],
      parts: [],
      count: 0,
      oversize: {
        kind: 'big-file',
        url: fillTemplate(`${RAW}/${repo}/${head}/{path}`, { path: f.filename }),
        reason: `${f.filename} is over the size limit`,
      },
    };
  }

  const parts: ReceiptPart[] = [];
  const items: RawItem[] = downloaded.done.map(({ file, part }) => {
    if (part) parts.push(part);
    return { id: file.path, body: file };
  });
  if (
    items.length > 0 &&
    items.some((i) => (i.body as GitFile).status === 'removed' || (i.body as GitFile).text === null)
  ) {
    // Removed files come from the listing (compare or commit), so it is part of the receipt.
    parts.unshift({
      url: listUrl,
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        files: window.slice(0, count).map((f) => ({
          filename: f.filename,
          status: f.status,
          ...(f.previous_filename ? { previous_filename: f.previous_filename } : {}),
        })),
      }),
    });
  }
  return { items, parts, count, oversize: null };
}

interface CommitDoc {
  parents?: Array<{ sha: string }>;
  files?: CompareFile[];
}

/**
 * One step over a single commit `base...head` whose files compare cannot list (COMPARE_FILE_CAP or more): reads
 * one page of the commit's file list (GET /repos/{repo}/commits/{head}, COMMIT_PAGE files a page) from position
 * `done`, then up to MAX_ITEMS_PER_STEP allowed files of it through readFiles. Every request goes through the
 * GitHub guard and the token's budget: about one list page per step plus one request per data file. Falls back
 * to the archive (E2B) only when the range is not that one commit (base is not its parent) or the commit has
 * more than COMMIT_MAX_FILES (2,950) files, whose list the API may cut at 3,000. On cvelistV5, 170 commits in the 24 hours to
 * 18 Dec 2026 19:00 UTC had at most about 900 files each.
 */
async function commitStep(
  ctx: PatternContext,
  cfg: ReturnType<typeof config>,
  base: string,
  head: string,
  done: number,
  tip: boolean,
): Promise<PatternResult> {
  const { repo } = cfg;
  const archiveInstead = (why: string) =>
    heavyResult(ctx, settled(head), {
      kind: 'big-file',
      url: archive(repo, head),
      reason: why.slice(0, 200),
    });
  const page = Math.floor(done / COMMIT_PAGE) + 1;
  const tooMany = `${head.slice(0, 7)} has more than ${COMMIT_MAX_FILES} files (the commit API lists 3,000 at most)`;
  if (page >= COMMIT_MAX_PAGES) return archiveInstead(tooMany);
  const listUrl = `${fillTemplate(`${API}/repos/${repo}/commits/{head}`, { head })}?per_page=${COMMIT_PAGE}&page=${page}`;
  let res: HttpResult;
  try {
    res = await request(ctx, listUrl, { accept: 'application/vnd.github+json', auth: auth(ctx) });
  } catch (err) {
    if (
      err instanceof PatternError &&
      (err.code === 'too-large' || (err.code === 'http' && err.status === 422))
    )
      return archiveInstead(`the file list of ${head.slice(0, 7)} cannot be read in a Worker`);
    throw err;
  }
  const doc = parseJson<CommitDoc>(res.text, 'commit');
  if (page === 1) {
    if (!(doc.parents ?? []).some((p) => p.sha === base))
      return archiveInstead(
        `more than ${COMPARE_FILE_CAP} files between ${base.slice(0, 7)} and ${head.slice(0, 7)}`,
      );
    const last = /[?&]page=(\d+)>;\s*rel="last"/.exec(res.headers.get('link') ?? '');
    if (last && Number(last[1]) >= COMMIT_MAX_PAGES) return archiveInstead(tooMany);
  }
  const files = doc.files ?? [];
  const offset = done - (page - 1) * COMMIT_PAGE;
  const rest = files.slice(offset);
  const lastPage = files.length < COMMIT_PAGE;
  // Allowed files of this page from `done`, each with its position in the commit's list.
  const picked: Array<{ f: CompareFile; at: number }> = [];
  let end = done + rest.length;
  for (let i = 0; i < rest.length; i++) {
    const f = rest[i] as CompareFile;
    const ext = f.filename.split('.').pop()?.toLowerCase() ?? '';
    if (
      f.status === 'unchanged' ||
      !DATA_EXTENSIONS.has(ext) ||
      !cfg.include.some((re) => re.test(f.filename))
    )
      continue;
    if (picked.length === MAX_ITEMS_PER_STEP) {
      end = done + i;
      break;
    }
    picked.push({ f, at: done + i });
  }

  const nextAt = (at: number): Cursor => {
    if (lastPage && at >= done + rest.length) {
      if (tip) return settled(head);
      return midCursor({ base: head, head, done: 0, tip: false });
    }
    return midCursor({ base, head, done: at, tip, commit: true });
  };

  const read = await readFiles(
    ctx,
    repo,
    head,
    picked.map((p) => p.f),
    listUrl,
  );
  if (read.oversize) return heavyResult(ctx, nextAt((picked[0]?.at ?? done) + 1), read.oversize);
  const reached = read.count < picked.length ? (picked[read.count]?.at ?? end) : end;
  const nextCursor = nextAt(reached);
  return {
    items: read.items,
    receipt: buildReceipt(ctx, read.parts),
    nextCursor,
    more: nextCursor.value.startsWith('{'),
  };
}

/** The cursor after `done` allowed files of `base...head` have been handled. */
function advance(base: string, head: string, done: number, tip: boolean, total: number): Cursor {
  if (done < total) return midCursor({ base, head, done, tip });
  // Range finished. At the branch head: settled. A narrowed range resumes from `head`.
  if (tip) return settled(head);
  return midCursor({ base: head, head, done: 0, tip: false });
}

async function compare(
  ctx: PatternContext,
  repo: string,
  base: string,
  head: string,
): Promise<Compare | 'missing'> {
  const files: CompareFile[] = [];
  let first: Compare | null = null;
  for (let page = 1; page <= COMPARE_FILE_CAP / COMPARE_PAGE; page++) {
    const url = `${fillTemplate(`${API}/repos/${repo}/compare/{base}...{head}`, { base, head })}?per_page=${COMPARE_PAGE}&page=${page}`;
    let res: HttpResult;
    try {
      res = await request(ctx, url, { accept: 'application/vnd.github+json', auth: auth(ctx) });
    } catch (err) {
      if (err instanceof PatternError && err.code === 'http' && (err.status === 404 || err.status === 422))
        return 'missing';
      throw err;
    }
    const doc = parseJson<Compare>(res.text, 'compare');
    first ??= doc;
    files.push(...(doc.files ?? []));
    if ((doc.files?.length ?? 0) < COMPARE_PAGE) break;
  }
  return { ...(first as Compare), files };
}
