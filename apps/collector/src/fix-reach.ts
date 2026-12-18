/**
 * fix-reach: guard (b) of advisory gold (docs/fix-commits.md). Checks whether the commit of an advisory `silver` fix
 * row is in its stored repo and sets `fix_commits.reachable`, `reach_status`, `reach_method` and `reach_checked_at`.
 * It never touches a grade: advisory rows stay silver until a reviewed PR sets ADVISORY_GOLD_CLEARED after a fresh
 * blind sample (packages/core/src/fix-commits.ts).
 *
 * Runs on its own hourly cron in the collector, a bounded slice per tick, so it can run across hours and days:
 *   - What is left to do lives in the rows themselves (reach_checked_at NULL, or a failed check older than
 *     REACH_RETRY_MS, at most REACH_MAX_ATTEMPTS times), so a guard stop or a deploy loses nothing; the next tick goes
 *     on from there. One check covers every advisory silver row naming the same (repo, commit). No row is started
 *     after REACH_TICK_MS, so the tick ends (and saves its spend) well inside the cron's wall time.
 *   - GitHub: every request goes through the patterns HTTP client with the shared GitHub guard (hourly cap across
 *     every Worker, per-host stops on 429 and rate-limit 403s, at most 2 in flight, stop all hosts when the token
 *     runs low). A
 *     refused reservation or a stop ends the GitHub part of the tick; the row is left for later.
 *   - The total is capped at REACH_GITHUB_TOTAL_CAP GitHub requests (the owner's approval, about 8,000), kept in
 *     ti_control.fix_reach_spend, which can also pause the job. A 401 (a bad token) pauses it, so a broken token
 *     cannot use up the budget. A 403 that is not a rate limit (a blocked, DMCA'd or private repo, SSO) closes every
 *     commit of that repo and the tick goes on (see RepoForbidden), once a later answer shows the token still works;
 *     REACH_FORBIDDEN_STREAK such 403s in a row pause the job instead. Any other unexpected 4xx is that row's `error`.
 *
 * How one commit is checked:
 *   - github.com: `GET /repos/{o}/{r}/compare/HEAD...{sha}?per_page=1`, of which only `status` is used; at most
 *     COMPARE_MAX_BYTES is read (a larger answer carries changed files, so it is `off_default`). `behind` or `identical`
 *     means the commit is in the default branch's history (reachable 1); `ahead` or `diverged` means it exists but not
 *     on the default branch (reachable 0: another branch, a tag, a fork, or force-pushed away). For a commit on the
 *     default branch the comparison holds no commits and no files, so no change is read. A 404 is checked once more
 *     against the repo's named default branch (one `GET /repos/{o}/{r}` per repo per tick), which tells a missing
 *     commit from a missing repo, and from a GitHub that does not take `HEAD` here.
 *   - any other host: git protocol v2 over HTTPS. `info/refs` for the server's capabilities, then one
 *     `git-upload-pack` fetch of that one SHA with `deepen 1` and `filter tree:0` (a single commit object; the
 *     answer is read only up to its `packfile` line and then dropped). A `packfile` means the server has the commit
 *     (reachable 1, `exists`: protocol v2 does not say from which branch); `not our ref` means it does not. A server
 *     without v2, shallow and filter is `unsupported` (reachable NULL): asking it would mean a large download.
 */
import { GITHUB_FLOOR_POOL, type GithubGuard, isGithubUrl } from '@ti/core/github-budget';
import { request } from '@ti/patterns/http';
import type { PatternContext } from '@ti/patterns/types';
import type { SourceConfig } from '@ti/sources/registry';

/** The hourly cron this job runs on (wrangler.jsonc). It plans no source. */
export const REACH_CRON = '20 * * * *';
/** The owner's approval (2026-12-17): about 8,000 GitHub requests in all. Raising it needs the owner. */
export const REACH_GITHUB_TOTAL_CAP = 8000;
/** Requests to all other git hosts in all. */
export const REACH_OTHER_TOTAL_CAP = 2000;
/** GitHub requests per tick: with the guard's own reads and writes this stays well inside one invocation. */
export const REACH_GITHUB_PER_TICK = 150;
/** Requests to other hosts per tick (two per commit). */
export const REACH_OTHER_PER_TICK = 60;
/**
 * The job starts no GitHub request once the hour's floor pool (GITHUB_FLOOR_POOL: every GitHub request that is not a
 * source's file read) has used this many. Source file reads have their own pool and can never fill the floor, so
 * busy sources cannot starve this job; with at most REACH_GITHUB_PER_TICK a tick, at least 350 of the floor stay
 * for the sources' head, compare and commit-list calls.
 */
export const REACH_GITHUB_HOUR_CEILING = GITHUB_FLOOR_POOL / 2;
/** A failed check is tried again after this long. */
export const REACH_RETRY_MS = 7 * 86_400_000;
/** Results written per batch, so a tick that dies loses at most this many checks. */
export const REACH_SAVE_EVERY = 10;
/**
 * Bytes read of a compare answer. A commit on the default branch gives a small answer (no commits, no files); one
 * off it carries the changed files, so an answer larger than this is `off_default` without reading it all.
 */
const COMPARE_MAX_BYTES = 256 * 1024;
/** No new row is started after this long, well inside the cron's wall time, so the spend is always saved. */
export const REACH_TICK_MS = 8 * 60_000;
/** A commit whose check failed this many times is not tried again (it stays `error`, reachable NULL). */
export const REACH_MAX_ATTEMPTS = 3;
/** 403s for this many owners' repos, with no normal GitHub answer between, pause the job (token refused). */
export const REACH_FORBIDDEN_STREAK = 3;
/** GitHub answers that mean the repo cannot be read at all: empty (409), gone (410), blocked (451). */
const REPO_GONE = new Set([409, 410, 451]);
const GIT_MAX_BYTES = 64 * 1024;
const GIT_TIMEOUT_MS = 20_000;
const MAX_GIT_REDIRECTS = 3;

export type ReachStatus =
  | 'default_branch'
  | 'exists'
  | 'off_default'
  | 'missing'
  | 'repo_missing'
  | 'unsupported'
  | 'error';
export type ReachMethod = 'github-compare' | 'git-upload-pack';

/** reachable as stored for each status (migration advisories/0008). */
export const REACHABLE_OF: Record<ReachStatus, 0 | 1 | null> = {
  default_branch: 1,
  exists: 1,
  off_default: 0,
  missing: 0,
  repo_missing: 0,
  unsupported: null,
  error: null,
};

export interface ReachTodo {
  repo: string;
  /** The 40-hex SHA. */
  ref: string;
}

export interface ReachResult extends ReachTodo {
  status: ReachStatus;
  method: ReachMethod;
  /** An `error` that is never tried again (its attempts are set to REACH_MAX_ATTEMPTS). */
  final?: boolean;
  /** With `final`: every commit of the repo still to check gets the same result (GitHub refused the repo). */
  wholeRepo?: boolean;
}

export interface ReachSpend {
  github: number;
  other: number;
  paused: boolean;
}

/** Where the job reads its to-do list and writes its results. `d1ReachStore` is the real one. */
export interface ReachStore {
  spend(): Promise<ReachSpend>;
  /** GitHub requests of the floor pool already reserved this UTC hour (github_budget: requests - file_requests). */
  githubHourUsed(now: Date): Promise<number>;
  /** Commits to check: never checked, or failed fewer than REACH_MAX_ATTEMPTS times and not for REACH_RETRY_MS. */
  todo(host: 'github' | 'other', limit: number, now: Date): Promise<ReachTodo[]>;
  /** Sets `paused`: GitHub refused the token, and a person has to look before the job sends anything more. */
  pause(now: Date): Promise<void>;
  /** Writes the results and adds the requests spent, in that order. */
  save(results: readonly ReachResult[], spent: { github: number; other: number }, now: Date): Promise<void>;
}

export interface ReachDeps {
  fetch: typeof fetch;
  now(): Date;
  wait(ms: number): Promise<void>;
  log(msg: string, extra?: Record<string, unknown>): void;
  userAgent: string;
  /** GITHUB_TOKEN. Without it no GitHub request is sent. */
  githubToken?: string;
  /** The shared guard over ti_control (`githubGuardFor`). Required for any GitHub request. */
  githubGuard?: GithubGuard;
}

export interface ReachSummary {
  checked: number;
  byStatus: Partial<Record<ReachStatus, number>>;
  githubRequests: number;
  otherRequests: number;
  /** Why the GitHub part stopped early, if it did. */
  githubStopped?: string;
}

const FULL_SHA = /^[0-9a-f]{40}$/;
const GITHUB_REPO = /^https:\/\/github\.com\/([a-z0-9-][a-z0-9._-]{0,99})\/([a-z0-9._-]{1,100})$/;
const BRANCH = /^[A-Za-z0-9._/+-]{1,200}$/;

/** A source entry for the patterns HTTP client: it reads only `id` and `rateLimit`. Never in the registry. */
const REACH_SOURCE = {
  id: 'fix-reach',
  name: 'fix-reach',
  gives: 'fix commit reachability',
  pattern: 'page',
  cadence: 'daily',
  licence: 'free',
  credit: '',
} as unknown as SourceConfig;

class GithubStopped extends Error {
  constructor(
    message: string,
    /** GitHub refused the token (401): the job pauses itself. */
    readonly badToken = false,
  ) {
    super(message);
  }
}

/**
 * GitHub answered a 403 that is not a rate limit (the guard's `isRateLimit403`): the repo is blocked, taken down,
 * private or behind SSO. It stops nothing (rule 5 in docs/fix-commits.md). Every commit of that repo is closed
 * (`error`, final), so the repo is never asked about again, and the tick goes on with other repos. A rate-limit 403
 * arrives as `github-budget` instead: it ends the tick and leaves the row for later.
 */
class RepoForbidden extends Error {}

/** One tick: GitHub rows first, then the other hosts. Never throws for one row's failure. */
export async function runFixReach(store: ReachStore, deps: ReachDeps): Promise<ReachSummary> {
  const summary: ReachSummary = { checked: 0, byStatus: {}, githubRequests: 0, otherRequests: 0 };
  const spend = await store.spend();
  if (spend.paused) {
    deps.log('fix-reach: paused');
    return summary;
  }
  const pending: ReachResult[] = [];
  const unsaved = { github: 0, other: 0 };
  const flush = async (force: boolean) => {
    if (!force && pending.length < REACH_SAVE_EVERY) return;
    if (pending.length === 0 && unsaved.github === 0 && unsaved.other === 0) return;
    await store.save(pending.splice(0), { ...unsaved }, deps.now());
    unsaved.github = 0;
    unsaved.other = 0;
  };
  const done = async (r: ReachResult) => {
    pending.push(r);
    summary.checked++;
    summary.byStatus[r.status] = (summary.byStatus[r.status] ?? 0) + 1;
    await flush(false);
  };

  const deadline = deps.now().getTime() + REACH_TICK_MS;
  const late = () => deps.now().getTime() >= deadline;
  try {
    await githubPart(store, deps, spend, summary, unsaved, done, late);
    if (!late()) await otherPart(store, deps, spend, summary, unsaved, done, late);
  } finally {
    await flush(true);
  }
  deps.log('fix-reach: tick', { ...summary });
  return summary;
}

type Done = (r: ReachResult) => Promise<void>;
type Late = () => boolean;

async function githubPart(
  store: ReachStore,
  deps: ReachDeps,
  spend: ReachSpend,
  summary: ReachSummary,
  unsaved: { github: number; other: number },
  done: Done,
  late: Late,
): Promise<void> {
  const left = Math.min(REACH_GITHUB_PER_TICK, REACH_GITHUB_TOTAL_CAP - spend.github);
  if (left <= 0) {
    summary.githubStopped = 'total cap reached';
    return;
  }
  if (!deps.githubToken || !deps.githubGuard) {
    summary.githubStopped = 'no GitHub token or guard';
    return;
  }
  if ((await store.githubHourUsed(deps.now())) >= REACH_GITHUB_HOUR_CEILING) {
    summary.githubStopped = 'hour is busy';
    return;
  }
  const guard = deps.githubGuard;
  let budget = left;
  let shareUsed = false;
  let tokenWorks = false;
  // Every reservation the guard grants is one request sent; count those, and refuse once this tick's share is used.
  const counted: GithubGuard = {
    reserve: async (now, host) => {
      if (budget <= 0) {
        shareUsed = true;
        return false;
      }
      const ok = await guard.reserve(now, host);
      if (ok) {
        budget--;
        summary.githubRequests++;
        unsaved.github++;
      }
      return ok;
    },
    record: (status, headers, now, body, host) => {
      // Any answer that is not a refusal or a server error shows the token still works (see `held` below).
      if (status < 500 && status !== 401 && status !== 403 && status !== 429) tokenWorks = true;
      return guard.record(status, headers, now, body, host);
    },
  };
  // Each commit costs at least one request, three at most; take no more rows than could be checked.
  const rows = await store.todo('github', left, deps.now());
  const gh = new GithubChecker(deps, counted);
  // Repos closed this tick after a 403: their other rows are closed with them (wholeRepo), so they are not asked.
  const forbidden = new Set<string>();
  // A 403 about one repo closes the repo, but only once GitHub has answered normally after it, or at the end of the
  // tick. 403s from REACH_FORBIDDEN_STREAK different owners with no normal answer between are the token or account
  // being refused (suspended, locked out, an edge block), not repos: nothing is closed and the job pauses (review,
  // PR #91). Owners, not repos, because rows come in repo order and one owner's repos (an org with SSO, a takedown of
  // several repos) sit next to each other: counting them would pause the job again after every unpause.
  let held: ReachTodo[] = [];
  const streak = new Set<string>();
  const closeHeld = async () => {
    for (const r of held)
      await done({ ...r, status: 'error', method: 'github-compare', final: true, wholeRepo: true });
    held = [];
  };
  for (const row of rows) {
    if (forbidden.has(row.repo)) continue;
    if (budget <= 0) {
      summary.githubStopped ??= 'tick share used';
      break;
    }
    if (late()) {
      summary.githubStopped = 'tick time used';
      break;
    }
    try {
      tokenWorks = false;
      const status = await gh.check(row);
      if (tokenWorks) {
        streak.clear();
        await closeHeld();
      }
      await done({ ...row, status, method: 'github-compare' });
    } catch (err) {
      if (err instanceof RepoForbidden) {
        forbidden.add(row.repo);
        held.push(row);
        streak.add(row.repo.split('/')[3] ?? row.repo);
        if (streak.size >= REACH_FORBIDDEN_STREAK) {
          held = [];
          summary.githubStopped = `${streak.size} owners' repos answered 403 in a row: the token looks refused`;
          await store.pause(deps.now());
          deps.log('fix-reach: GitHub answered 403 for several owners in a row; job paused', {
            owners: streak.size,
          });
          return;
        }
        continue;
      }
      if (err instanceof GithubStopped) {
        // A 429 or rate-limit 403 (or a refused reservation) leaves the row for later, and the repos held after a 403
        // too: nothing after them showed that the token still works.
        held = [];
        summary.githubStopped = shareUsed ? 'tick share used' : err.message;
        if (err.badToken) {
          await store.pause(deps.now());
          deps.log('fix-reach: GitHub refused the token; job paused');
        }
        break;
      }
      throw err;
    }
  }
  // Fewer than REACH_FORBIDDEN_STREAK in a row: those repos refused this token on their own.
  await closeHeld();
}

/** Patterns error codes after which the row is marked `error` (tried again later) rather than ending the tick. */
const ROW_ERRORS = new Set(['timeout', 'network', 'server', 'too-large', 'http', 'parse']);

function codeOf(err: unknown): { code?: string; status?: number } {
  if (typeof err === 'object' && err !== null && (err as { name?: string }).name === 'PatternError')
    return err as { code?: string; status?: number };
  return {};
}

class GithubChecker {
  /** Default branch per repo for this tick; null when the repo is gone. */
  private readonly branches = new Map<string, string | null>();
  /** False once GitHub has answered 404 for `HEAD` where the named default branch worked. */
  private headWorks = true;

  constructor(
    private readonly deps: ReachDeps,
    private readonly guard: GithubGuard,
  ) {}

  /** A new context per call: the patterns client counts requests per context (MAX_REQUESTS_PER_STEP). */
  private ctx(): PatternContext {
    return {
      source: REACH_SOURCE,
      cursor: null,
      userAgent: this.deps.userAgent,
      fetch: this.deps.fetch,
      wait: this.deps.wait,
      log: () => {},
      now: this.deps.now,
      credentials: this.deps.githubToken ? { github: this.deps.githubToken } : {},
      githubGuard: this.guard,
    };
  }

  private async get(path: string, maxBytes: number): Promise<{ status: number; text: string }> {
    try {
      const res = await request(this.ctx(), `https://api.github.com${path}`, {
        accept: 'application/vnd.github+json',
        auth: { credential: 'github', header: 'authorization', scheme: 'Bearer' },
        maxBytes,
      });
      return { status: res.status, text: res.text };
    } catch (err) {
      const { code, status } = codeOf(err);
      if (code === 'github-budget' || code === 'github-deferred' || code === 'rate-limited')
        throw new GithubStopped((err as Error).message.slice(0, 200));
      if (code === 'http' && status !== undefined) {
        if (status === 404 || status === 422 || REPO_GONE.has(status)) return { status, text: '' };
        if (status === 403) throw new RepoForbidden('GitHub answered 403 for this repo');
        // A 401 is a bad token: every later request would fail the same way, so the job pauses. Any other 4xx is
        // this row's own problem: it becomes `error`, which is tried REACH_MAX_ATTEMPTS times at most.
        if (status === 401) throw new GithubStopped('GitHub answered 401', true);
      }
      throw err;
    }
  }

  async check(row: ReachTodo): Promise<ReachStatus> {
    const m = GITHUB_REPO.exec(row.repo);
    if (!m || !FULL_SHA.test(row.ref)) return 'unsupported';
    const slug = `${m[1]}/${m[2]}`;
    try {
      if (this.headWorks) {
        const first = await this.compare(slug, 'HEAD', row.ref);
        if (first !== null) return first;
      }
      const branch = await this.defaultBranch(slug);
      if (branch === null) return 'repo_missing';
      if (branch === undefined) return 'error';
      const second = await this.compare(slug, branch, row.ref);
      if (second === null) return 'missing';
      // GitHub found the commit against the named branch after a 404 for HEAD: stop asking for HEAD this tick.
      this.headWorks = false;
      return second;
    } catch (err) {
      if (err instanceof GithubStopped || err instanceof RepoForbidden) throw err;
      if (ROW_ERRORS.has(codeOf(err).code ?? '')) return 'error';
      throw err;
    }
  }

  /** null for a 404 or 422 (commit not found against this base). */
  private async compare(slug: string, base: string, sha: string): Promise<ReachStatus | null> {
    let res: { status: number; text: string };
    try {
      res = await this.get(`/repos/${slug}/compare/${base}...${sha}?per_page=1`, COMPARE_MAX_BYTES);
    } catch (err) {
      // Only a comparison with commits and files gets this large: the commit is not on the default branch.
      if (codeOf(err).code === 'too-large') return 'off_default';
      throw err;
    }
    if (res.status === 404 || res.status === 422) return null;
    if (REPO_GONE.has(res.status)) return 'repo_missing';
    let status: unknown;
    try {
      status = (JSON.parse(res.text) as { status?: unknown }).status;
    } catch {
      return 'error';
    }
    if (status === 'behind' || status === 'identical') return 'default_branch';
    if (status === 'ahead' || status === 'diverged') return 'off_default';
    return 'error';
  }

  /** The default branch, null when the repo is gone, undefined when GitHub's answer could not be read. */
  private async defaultBranch(slug: string): Promise<string | null | undefined> {
    if (this.branches.has(slug)) return this.branches.get(slug);
    const res = await this.get(`/repos/${slug}`, 1024 * 1024);
    let branch: string | null | undefined;
    if (res.status === 404 || res.status === 422 || REPO_GONE.has(res.status)) branch = null;
    else {
      try {
        const b = (JSON.parse(res.text) as { default_branch?: unknown }).default_branch;
        branch = typeof b === 'string' && BRANCH.test(b) && !b.includes('..') ? b : undefined;
      } catch {
        branch = undefined;
      }
    }
    if (branch !== undefined) this.branches.set(slug, branch);
    return branch;
  }
}

async function otherPart(
  store: ReachStore,
  deps: ReachDeps,
  spend: ReachSpend,
  summary: ReachSummary,
  unsaved: { github: number; other: number },
  done: Done,
  late: Late,
): Promise<void> {
  let budget = Math.min(REACH_OTHER_PER_TICK, REACH_OTHER_TOTAL_CAP - spend.other);
  if (budget < 2) return;
  const rows = await store.todo('other', Math.ceil(budget / 2), deps.now());
  /** Hosts that refused this tick (403, 418, 429): no more requests to them until the next tick. */
  const refused = new Set<string>();
  /** What each repo's info/refs said, for this tick. */
  const caps = new Map<string, RepoCaps>();
  /** Every fetch, each redirect hop included, takes one from the budget. */
  const take = (): boolean => {
    if (budget <= 0) return false;
    budget--;
    summary.otherRequests++;
    unsaved.other++;
    return true;
  };
  const send: Send = (url, init) => gitFetch(deps, url, init, take);
  for (const row of rows) {
    if (budget < 1 || late()) break;
    let host: string;
    try {
      host = new URL(row.repo).hostname;
    } catch {
      await done({ ...row, status: 'unsupported', method: 'git-upload-pack' });
      continue;
    }
    if (refused.has(host)) continue;
    const status = await checkGit(row, send, caps, refused).catch((err: unknown) => {
      if (err instanceof HostRefused) {
        // The host that refused may be a redirect target: no more requests to it, nor to the row's own host.
        refused.add(host);
        refused.add(err.host);
        return 'error' as const;
      }
      if (err instanceof OutOfBudget) return null;
      return 'error' as const;
    });
    if (status === null) break;
    await done({ ...row, status, method: 'git-upload-pack' });
  }
}

class HostRefused extends Error {
  constructor(readonly host: string) {
    super(`${host} refused`);
  }
}
class OutOfBudget extends Error {}

interface GitCaps {
  shallow: boolean;
  filter: boolean;
  objectFormat: string | null;
}

/** A repo's info/refs answer: where it was served from, its v2 capabilities (null: not v2) and its v0 tips. */
interface RepoCaps {
  base: string;
  caps: GitCaps | null;
  tips: ReadonlySet<string>;
}

/**
 * One fetch to a non-GitHub git host: redirects followed by hand (https only, never to GitHub, each hop counted by
 * `take`), a timeout. Returns the answer and the address that gave it.
 */
async function gitFetch(
  deps: ReachDeps,
  start: string,
  init: RequestInit,
  take: () => boolean,
): Promise<{ res: Response; url: string }> {
  let url = start;
  for (let hops = 0; ; hops++) {
    if (!take()) throw new OutOfBudget();
    const u = new URL(url);
    if (u.protocol !== 'https:' || isGithubUrl(url)) throw new Error('fix-reach: refused URL');
    const headers = new Headers(init.headers);
    headers.set('user-agent', deps.userAgent);
    headers.set('git-protocol', 'version=2');
    const res = await deps.fetch(url, {
      ...init,
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(GIT_TIMEOUT_MS),
    });
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      await res.body?.cancel().catch(() => {});
      if (hops >= MAX_GIT_REDIRECTS || init.method === 'POST') throw new Error('fix-reach: redirect');
      url = new URL(res.headers.get('location') as string, url).href;
      continue;
    }
    return { res, url };
  }
}

type Send = (url: string, init: RequestInit) => Promise<{ res: Response; url: string }>;

const INFO_REFS = '/info/refs?service=git-upload-pack';
const ADVERTISEMENT = 'application/x-git-upload-pack-advertisement';

async function checkGit(
  row: ReachTodo,
  send: Send,
  caps: Map<string, RepoCaps>,
  refused: ReadonlySet<string>,
): Promise<ReachStatus> {
  if (isGithubUrl(row.repo) || !FULL_SHA.test(row.ref) || !row.repo.startsWith('https://'))
    return 'unsupported';
  const repo = row.repo.replace(/\/+$/, '');
  let info = caps.get(repo);
  if (info === undefined) {
    const { res, url } = await send(`${repo}${INFO_REFS}`, { method: 'GET' });
    refusedCheck(res, url);
    // The fetch goes where info/refs was served from (a moved repo, a canonical `.git` address).
    const base = url.endsWith(INFO_REFS) ? url.slice(0, -INFO_REFS.length) : repo;
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      // A 404 may only mean this web address is not where the repo is cloned from: not proof the commit is missing.
      if (res.status === 404 || res.status === 401 || res.status === 410)
        info = { base, caps: null, tips: new Set() };
      else return 'error';
    } else if (!(res.headers.get('content-type') ?? '').startsWith(ADVERTISEMENT)) {
      // A web page or the dumb HTTP protocol: not a smart git server.
      await res.body?.cancel().catch(() => {});
      info = { base, caps: null, tips: new Set() };
    } else {
      const lines = pktLines(await readCapped(res, GIT_MAX_BYTES));
      const v2 = parseCaps(lines);
      // Protocol v0 lists only branch and tag tips: a SHA that is one of them is there.
      const tips = new Set(v2 ? [] : lines.map((l) => l.slice(0, 40)).filter((t) => FULL_SHA.test(t)));
      info = { base, caps: v2, tips };
    }
    caps.set(repo, info);
  }
  if (info.tips.has(row.ref)) return 'exists';
  const cap = info.caps;
  if (cap === null || !cap.shallow || !cap.filter) return 'unsupported';
  // info/refs (cached) was served by a host that has since refused this tick.
  if (refused.has(new URL(info.base).hostname)) throw new HostRefused(new URL(info.base).hostname);
  const body =
    pkt('command=fetch\n') +
    (cap.objectFormat ? pkt(`object-format=${cap.objectFormat}\n`) : '') +
    '0001' +
    pkt('deepen 1\n') +
    pkt('filter tree:0\n') +
    pkt('no-progress\n') +
    pkt(`want ${row.ref}\n`) +
    pkt('done\n') +
    '0000';
  const { res, url } = await send(`${info.base}/git-upload-pack`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-git-upload-pack-request',
      accept: 'application/x-git-upload-pack-result',
    },
    body,
  });
  refusedCheck(res, url);
  const lines = pktLines(await readUntilPackfile(res));
  if (lines.some((l) => /not our ref/i.test(l))) return 'missing';
  if (res.status === 200 && lines.includes('packfile')) return 'exists';
  return 'error';
}

/** Statuses after which a host gets no more requests this tick (the row is tried again after REACH_RETRY_MS). */
const REFUSING = new Set([403, 418, 429]);

function refusedCheck(res: Response, url: string): void {
  if (REFUSING.has(res.status)) {
    res.body?.cancel().catch(() => {});
    throw new HostRefused(new URL(url).hostname);
  }
}

/** One pkt-line: four hex digits of length (including themselves), then the data. */
export function pkt(s: string): string {
  const n = new TextEncoder().encode(s).byteLength + 4;
  return n.toString(16).padStart(4, '0') + s;
}

/**
 * The text of each pkt-line in `buf`, without a trailing newline; flush (0000), delim (0001) and response-end
 * (0002) packets are skipped. Stops at anything that is not a pkt-line (pack data after a sideband byte included).
 */
export function pktLines(buf: Uint8Array): string[] {
  const out: string[] = [];
  const dec = new TextDecoder();
  let at = 0;
  while (at + 4 <= buf.byteLength) {
    const head = dec.decode(buf.subarray(at, at + 4));
    if (!/^[0-9a-f]{4}$/i.test(head)) break;
    const len = Number.parseInt(head, 16);
    if (len < 4) {
      at += 4;
      continue;
    }
    if (at + len > buf.byteLength) break;
    out.push(dec.decode(buf.subarray(at + 4, at + len)).replace(/\n$/, ''));
    // After `packfile` the data is sideband pack bytes: stop reading lines.
    if (out[out.length - 1] === 'packfile') break;
    at += len;
  }
  return out;
}

/** v2 capabilities from an info/refs answer, or null when the server did not speak protocol v2. */
export function parseCaps(lines: readonly string[]): GitCaps | null {
  if (!lines.includes('version 2')) return null;
  const fetchLine = lines.find((l) => l === 'fetch' || l.startsWith('fetch='));
  if (!fetchLine) return { shallow: false, filter: false, objectFormat: null };
  const features = fetchLine.startsWith('fetch=') ? fetchLine.slice(6).split(' ') : [];
  const format = lines.find((l) => l.startsWith('object-format='));
  return {
    shallow: features.includes('shallow'),
    filter: features.includes('filter'),
    objectFormat: format ? format.slice('object-format='.length) : null,
  };
}

async function readCapped(res: Response, max: number): Promise<Uint8Array> {
  return readStream(res, max, () => false);
}

/** Reads until the `packfile` pkt-line has arrived (or GIT_MAX_BYTES), then drops the rest of the answer. */
async function readUntilPackfile(res: Response): Promise<Uint8Array> {
  return readStream(res, GIT_MAX_BYTES, (buf) => pktLines(buf).includes('packfile'));
}

async function readStream(
  res: Response,
  max: number,
  enough: (buf: Uint8Array) => boolean,
): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array();
  const reader = res.body.getReader();
  let buf = new Uint8Array();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const next = new Uint8Array(buf.byteLength + value.byteLength);
      next.set(buf);
      next.set(value, buf.byteLength);
      buf = next.byteLength > max ? next.subarray(0, max) : next;
      if (buf.byteLength >= max || enough(buf)) break;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return buf;
}

/** The real store, over ti_advisories (rows) and ti_control (spend, the GitHub hour, the write meter). */
export function d1ReachStore(advisories: D1Database, control: D1Database): ReachStore {
  return {
    async spend() {
      const row = await control
        .prepare("SELECT github, other, paused FROM fix_reach_spend WHERE id = 'total'")
        .first<{ github: number; other: number; paused: number }>();
      return { github: row?.github ?? 0, other: row?.other ?? 0, paused: row?.paused === 1 };
    },
    async githubHourUsed(now) {
      const row = await control
        .prepare('SELECT requests - file_requests AS floor FROM github_budget WHERE hour = ?1')
        .bind(now.toISOString().slice(0, 13))
        .first<{ floor: number }>();
      return row?.floor ?? 0;
    },
    async todo(host, limit, now) {
      if (limit <= 0) return [];
      const retryBefore = new Date(now.getTime() - REACH_RETRY_MS).toISOString();
      // A partial index row per commit still to do (or to retry); see 0008_fix_reach.sql.
      // The first three conditions repeat the partial index's WHERE (fix_commits_reach_todo) so SQLite uses it.
      const { results } = await advisories
        .prepare(
          `SELECT repo, ref, MAX(own_record) AS own FROM fix_commits
           WHERE origin = 'advisory' AND grade = 'silver' AND (reach_checked_at IS NULL OR reach_status = 'error')
             AND (reach_checked_at IS NULL OR (reach_checked_at < ?1 AND reach_attempts < ?3))
             AND sha IS NOT NULL
             AND ${host === 'github' ? '' : 'NOT '}(repo LIKE 'https://github.com/%')
           GROUP BY repo, ref
           ORDER BY own DESC, repo, ref
           LIMIT ?2`,
        )
        .bind(retryBefore, limit, REACH_MAX_ATTEMPTS)
        .all<{ repo: string; ref: string }>();
      return results.map((r) => ({ repo: r.repo, ref: r.ref }));
    },
    async pause(now) {
      await control.batch([
        control
          .prepare(
            `INSERT INTO fix_reach_spend (id, paused, updated_at) VALUES ('total', 1, ?1)
             ON CONFLICT (id) DO UPDATE SET paused = 1, updated_at = excluded.updated_at`,
          )
          .bind(now.toISOString()),
        control
          .prepare(
            'INSERT INTO budget (day, d1_writes) VALUES (?1, 1) ON CONFLICT (day) DO UPDATE SET d1_writes = d1_writes + 1',
          )
          .bind(now.toISOString().slice(0, 10)),
      ]);
    },
    async save(results, spent, now) {
      const at = now.toISOString();
      let changed = 0;
      if (results.length > 0) {
        const out = await advisories.batch(
          results.map((r) =>
            advisories
              .prepare(
                // The index's own conditions, so this finds the rows through fix_commits_reach_todo instead of
                // scanning the table, and touches only the advisory silver rows the job is for.
                `UPDATE fix_commits SET reachable = ?3, reach_status = ?4, reach_method = ?5, reach_checked_at = ?6,
                   reach_attempts = CASE WHEN ?7 = 1 THEN MAX(reach_attempts, ?8)
                     ELSE reach_attempts + (CASE WHEN ?4 = 'error' THEN 1 ELSE 0 END) END
                 WHERE origin = 'advisory' AND grade = 'silver' AND (reach_checked_at IS NULL OR reach_status = 'error')
                   AND repo = ?1 AND (?9 = 1 OR ref = ?2)`,
              )
              .bind(
                r.repo,
                r.ref,
                REACHABLE_OF[r.status],
                r.status,
                r.method,
                at,
                r.final ? 1 : 0,
                REACH_MAX_ATTEMPTS,
                r.final && r.wholeRepo ? 1 : 0,
              ),
          ),
        );
        for (const o of out) changed += o.meta.changes ?? 0;
      }
      // Steady writes are counted on the daily meter, never blocked (packages/core/src/budget.ts). An updated row
      // can also leave the partial index: two writes each, counted high.
      const writes = changed * 2 + 1;
      await control.batch([
        control
          .prepare(
            `INSERT INTO fix_reach_spend (id, github, other, updated_at) VALUES ('total', ?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET github = github + excluded.github, other = other + excluded.other,
               updated_at = excluded.updated_at`,
          )
          .bind(spent.github, spent.other, at),
        control
          .prepare(
            'INSERT INTO budget (day, d1_writes) VALUES (?1, ?2) ON CONFLICT (day) DO UPDATE SET d1_writes = d1_writes + excluded.d1_writes',
          )
          .bind(at.slice(0, 10), writes),
      ]);
    },
  };
}
