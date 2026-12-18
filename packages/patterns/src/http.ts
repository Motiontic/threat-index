import {
  ALL_GITHUB_HOSTS,
  GITHUB_FILE_POOL,
  GITHUB_HOURLY_CAP,
  GITHUB_MAX_IN_FLIGHT,
  GITHUB_SOURCE_HOURLY_SHARE,
  type GithubRefusal,
  type GithubStop,
  githubStopFor,
  githubStopKeyOf,
  githubStopsFor,
  isGithubUrl,
  stopsGithubHost,
} from '@ti/core/github-budget';
import { perWindowOf } from '@ti/core/rate-budget';
import type { CredentialName } from '@ti/core/types';
import { MAX_RETRY_AFTER_SECONDS, PatternError } from './errors';
import type { PatternContext } from './types';

/** The only way a pattern reaches the network. It calls `ctx.fetch` and nothing else. */
export const MAX_BODY_BYTES = 5 * 1024 * 1024;
export const MAX_INLINE_WAIT_MS = 10_000;
/** Connections a Worker may have awaiting headers at once. */
export const MAX_PARALLEL = 6;
export const MAX_REQUESTS_PER_STEP = 60;
export const DEFAULT_TIMEOUT_MS = 20_000;
const DEFAULT_RATE_LIMIT_WAIT_MS = 60_000;
const MAX_REDIRECTS = 3;

export interface RequestOptions {
  method?: 'GET' | 'HEAD';
  accept?: string;
  /** A validator from `validatorOf`: sent as `If-None-Match` (ETag) or `If-Modified-Since` (`lm:` prefix). */
  validator?: string | null;
  range?: { start: number; end: number };
  /** Sends `ctx.credentials[credential]` to the origin of `url` only. */
  auth?: { credential: CredentialName; header: string; scheme?: string };
  maxBytes?: number;
  timeoutMs?: number;
  /** Decodes the body; pass one `TextDecoder` across ranged reads so split characters stay whole. */
  decoder?: TextDecoder;
}

export interface HttpResult {
  url: string;
  status: number;
  notModified: boolean;
  headers: Headers;
  text: string;
  validator: string | null;
  truncated: boolean;
  /** Bytes read from the body. */
  bytes: number;
}

/** The ETag, else `lm:<Last-Modified>`, else null. */
export function validatorOf(headers: Headers): string | null {
  const etag = headers.get('etag');
  if (etag) return etag;
  const lm = headers.get('last-modified');
  return lm ? `lm:${lm}` : null;
}

interface State {
  count: number;
  active: number;
  waiters: Array<() => void>;
  tail: Promise<void>;
  started: boolean;
}
const STATES = new WeakMap<PatternContext, State>();

/**
 * GitHub limits that hold per process (one Worker isolate, one Node process), across every context, with or
 * without `ctx.githubGuard`: at most GITHUB_MAX_IN_FLIGHT requests at once, and after a 429 or a rate-limit 403 (or
 * a low X-RateLimit-Remaining, or a Retry-After) no request to the host that answered until its stop ends.
 */
interface GithubProcessState {
  active: number;
  waiters: Array<() => void>;
  /** Per stop key (githubStopKeyOf: the host, or GITHUB_CONTENTS_KEY for contents reads). */
  stops: Map<string, GithubStop>;
}
const GITHUB: GithubProcessState = { active: 0, waiters: [], stops: new Map() };
/**
 * Raw files on GitHub get the GitHub token too, as api.github.com requests do. Since 18 Dec 2026 a raw file URL is
 * sent to the contents API instead whenever a token is held (rawToContentsUrl); only a raw URL that cannot be mapped
 * still goes to raw.githubusercontent.com, with the token. The usual credential rules hold: the start URL's own
 * origin only, never after a cross-origin redirect.
 */
const RAW_GITHUB_ORIGIN = 'https://raw.githubusercontent.com';
const GITHUB_AUTH = { credential: 'github', header: 'authorization', scheme: 'Bearer' } as const;
/** The media type that makes the contents API answer with the file's bytes (up to 100 MB) instead of JSON. */
export const GITHUB_RAW_MEDIA = 'application/vnd.github.raw';

/**
 * `https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}` as the contents API URL
 * `https://api.github.com/repos/{owner}/{repo}/contents/{path}?ref={ref}`, or null when `url` is not a plain raw
 * file URL (a query, a fragment, a `refs/…` ref whose end is ambiguous, or fewer than four segments).
 *
 * Why (18 Dec 2026): raw.githubusercontent.com answered 429 to the first raw fetch of the 18:00 staging cycle,
 * with the token attached, while the same token had 4,844 of 5,000 api.github.com requests left. Raw answers
 * carry no X-RateLimit headers with or without a token, so its limit is not the token's: it is the shared
 * Cloudflare egress IP's, and nothing MTI does can budget it. The contents API with GITHUB_RAW_MEDIA serves the
 * same bytes, counts each request (a 304 too) against the token's own 5,000 an hour, and reports what is left
 * in X-RateLimit-Remaining, which the guard already reads and stops on.
 */
export function rawToContentsUrl(url: string): string | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.origin !== RAW_GITHUB_ORIGIN || u.search || u.hash) return null;
  const parts = u.pathname.split('/').slice(1);
  if (parts.length < 4 || parts.some((p) => p === '' || p === '.' || p === '..')) return null;
  const [owner, repo, ref, ...path] = parts as [string, string, string, ...string[]];
  if (ref === 'refs') return null;
  let refValue: string;
  try {
    refValue = decodeURIComponent(ref);
  } catch {
    return null;
  }
  return `https://api.github.com/repos/${owner}/${repo}/contents/${path.join('/')}?ref=${encodeURIComponent(refValue)}`;
}
/** Bytes of a GitHub 4xx body read to see whether it names a secondary rate limit. Never logged. */
const GITHUB_ERROR_PEEK_BYTES = 2048;

/** Tests only: forgets the per-process GitHub state (in-flight count and stop). */
export function resetGithubProcessState(): void {
  GITHUB.active = 0;
  GITHUB.waiters = [];
  GITHUB.stops = new Map();
}

/** The per-process stop for `host` (its own, or one for every host), if one is active at `now`. */
export function githubProcessStop(now: Date, host: string): GithubStop | null {
  const at = now.toISOString();
  for (const key of [host, ALL_GITHUB_HOSTS]) {
    const stop = GITHUB.stops.get(key);
    if (stop && stop.until > at) return stop;
  }
  return null;
}

function holdStop(key: string, stop: GithubStop | null): void {
  const held = GITHUB.stops.get(key);
  if (stop && (!held || stop.until > held.until)) GITHUB.stops.set(key, stop);
}

function stateOf(ctx: PatternContext): State {
  let st = STATES.get(ctx);
  if (!st) {
    st = { count: 0, active: 0, waiters: [], tail: Promise.resolve(), started: false };
    STATES.set(ctx, st);
  }
  return st;
}

export async function request(
  ctx: PatternContext,
  rawUrl: string,
  rawOpts: RequestOptions = {},
): Promise<HttpResult> {
  if (!ctx.userAgent.trim()) throw new PatternError('a User-Agent with a contact is required', 'runtime');
  // With a token, a raw GitHub file is read through the contents API (rawToContentsUrl). Without one the raw URL
  // stays: the unauthenticated API allows 60 requests an hour per IP, which is worse than raw.
  const contents = ctx.credentials?.github ? rawToContentsUrl(rawUrl) : null;
  const url = contents ?? rawUrl;
  const opts: RequestOptions = contents
    ? { ...rawOpts, accept: GITHUB_RAW_MEDIA, auth: GITHUB_AUTH }
    : rawOpts;
  let origin: string;
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('protocol');
    origin = u.origin;
  } catch {
    throw new PatternError('not a valid http(s) URL', 'runtime');
  }
  const st = stateOf(ctx);
  // GitHub is never waited on and retried: a 429 or rate-limit 403 stops GitHub requests instead (github-budget.ts).
  const send = isGithubUrl(url) ? githubOnce : withRateLimitRetry;
  const perMinute = ctx.source.rateLimit?.perMinute;
  if (perMinute && perMinute > 0) {
    // One at a time, spaced apart.
    const prev = st.tail;
    let release: () => void = () => {};
    st.tail = new Promise<void>((r) => {
      release = r;
    });
    try {
      await prev;
      if (st.started) await ctx.wait(Math.ceil(60_000 / perMinute));
      st.started = true;
      await sharedSlot(ctx, perMinute);
      return await send(ctx, st, url, origin, opts);
    } finally {
      release();
    }
  }
  while (st.active >= MAX_PARALLEL) await new Promise<void>((r) => st.waiters.push(r));
  st.active++;
  try {
    return await send(ctx, st, url, origin, opts);
  } finally {
    st.active--;
    st.waiters.shift()?.();
  }
}

/** Tries at the shared budget before a step gives up for now; between tries it waits for the next window. */
export const SHARED_TRIES = 3;

/**
 * Takes one slot of the source's shared budget (`rateLimit.shared`, rate-budget.ts) before a request. A full window
 * is waited out; after SHARED_TRIES full windows the step stops `rate-limited` and resumes from its cursor later.
 */
async function sharedSlot(ctx: PatternContext, perMinute: number): Promise<void> {
  const group = ctx.source.rateLimit?.shared;
  if (!group || !ctx.rateGuard) return;
  const perWindow = perWindowOf(perMinute);
  for (let i = 1; ; i++) {
    let waitMs: number;
    try {
      waitMs = await ctx.rateGuard.take(group, perWindow, ctx.now());
    } catch (cause) {
      // Fail closed: no slot, no request.
      throw new PatternError(`rate budget: could not reserve a ${group} request`, 'rate-limited', {
        retryAfterSeconds: 60,
        cause,
      });
    }
    if (waitMs <= 0) return;
    if (i >= SHARED_TRIES)
      throw new PatternError(`rate budget: the shared ${group} budget is full`, 'rate-limited', {
        retryAfterSeconds: Math.ceil(waitMs / 1000),
      });
    ctx.log('rate budget full', { group, waitMs });
    await ctx.wait(waitMs);
  }
}

function isRateLimited(res: Response): boolean {
  if (res.status === 429 || res.status === 503) return true;
  return (
    res.status === 403 && (res.headers.has('retry-after') || res.headers.get('x-ratelimit-remaining') === '0')
  );
}

function rateLimitWaitMs(ctx: PatternContext, headers: Headers): number {
  const ra = headers.get('retry-after');
  if (ra) {
    const secs = Number(ra);
    if (Number.isFinite(secs) && secs >= 0) return secs * 1000;
    const at = Date.parse(ra);
    if (!Number.isNaN(at)) return Math.max(0, at - ctx.now().getTime());
  }
  const reset = Number(headers.get('x-ratelimit-reset'));
  if (headers.get('x-ratelimit-reset') && Number.isFinite(reset))
    return Math.max(0, reset * 1000 - ctx.now().getTime());
  return DEFAULT_RATE_LIMIT_WAIT_MS;
}

async function withRateLimitRetry(
  ctx: PatternContext,
  st: State,
  url: string,
  origin: string,
  opts: RequestOptions,
): Promise<HttpResult> {
  for (let attempt = 0; ; attempt++) {
    const out = await once(ctx, st, url, origin, opts);
    if (!('limited' in out)) return out;
    const waitMs = rateLimitWaitMs(ctx, out.limited.headers);
    if (attempt === 0 && waitMs <= MAX_INLINE_WAIT_MS) {
      await ctx.wait(waitMs);
      continue;
    }
    throw new PatternError(`rate limited (${out.limited.status})`, 'rate-limited', {
      status: out.limited.status,
      retryAfterSeconds: Math.min(Math.ceil(waitMs / 1000), MAX_RETRY_AFTER_SECONDS),
    });
  }
}

/** One attempt, no wait and no retry. Only a non-GitHub hop after a redirect can come back limited here. */
async function githubOnce(
  ctx: PatternContext,
  st: State,
  url: string,
  origin: string,
  opts: RequestOptions,
): Promise<HttpResult> {
  const out = await once(ctx, st, url, origin, opts);
  if (!('limited' in out)) return out;
  throw new PatternError(`rate limited (${out.limited.status})`, 'rate-limited', {
    status: out.limited.status,
    retryAfterSeconds: Math.min(
      Math.ceil(rateLimitWaitMs(ctx, out.limited.headers) / 1000),
      MAX_RETRY_AFTER_SECONDS,
    ),
  });
}

/** Waits for one of the GITHUB_MAX_IN_FLIGHT slots; gives up when `signal` aborts. Returns the release. */
async function githubSlot(signal: AbortSignal): Promise<() => void> {
  while (GITHUB.active >= GITHUB_MAX_IN_FLIGHT) {
    if (signal.aborted) {
      // A free slot this waiter was woken for goes to the next one.
      if (GITHUB.active < GITHUB_MAX_IN_FLIGHT) GITHUB.waiters.shift()?.();
      throw signal.reason ?? new Error('aborted');
    }
    await new Promise<void>((resolve) => {
      const wake = () => {
        const i = GITHUB.waiters.indexOf(wake);
        if (i > -1) GITHUB.waiters.splice(i, 1);
        signal.removeEventListener('abort', wake);
        resolve();
      };
      GITHUB.waiters.push(wake);
      signal.addEventListener('abort', wake, { once: true });
    });
  }
  GITHUB.active++;
  let released = false;
  return () => {
    if (released) return;
    released = true;
    GITHUB.active--;
    GITHUB.waiters.shift()?.();
  };
}

/** Before a GitHub request is sent: refused while `host` has an active stop or when the guard says no. */
async function githubBefore(ctx: PatternContext, host: string): Promise<void> {
  const now = ctx.now();
  const stop = githubProcessStop(now, host);
  if (stop)
    throw new PatternError(
      `github-budget: requests to ${host} stopped until ${stop.until} (${stop.reason})`,
      'github-budget',
    );
  if (!ctx.githubGuard) return;
  let ok: boolean;
  try {
    ok = await ctx.githubGuard.reserve(now, host);
  } catch (cause) {
    // Fail closed: no reservation, no request.
    throw new PatternError('github-budget: could not reserve a GitHub request', 'github-budget', { cause });
  }
  if (!ok) {
    let why: GithubRefusal = 'stopped';
    try {
      why = (await ctx.githubGuard.refusal?.(now, host)) ?? 'stopped';
    } catch {
      // Unknown: treated as a stop, the stricter reading.
    }
    if (why === 'stopped')
      throw new PatternError(
        `github-budget: GitHub request to ${host} refused (${host} stopped)`,
        'github-budget',
      );
    throw new PatternError(
      why === 'source-share'
        ? `github-deferred: this source's GitHub share for the hour is used (${GITHUB_SOURCE_HOURLY_SHARE})`
        : why === 'file-pool'
          ? `github-deferred: the sources' GitHub file reads for the hour are used (${GITHUB_FILE_POOL})`
          : `github-deferred: the GitHub hourly cap is reached (${GITHUB_HOURLY_CAP})`,
      'github-deferred',
    );
  }
}

/**
 * After a GitHub response: records it, stops `host` in this process, and fails on a 429, a rate-limit 403 or a
 * secondary limit (never retried). Any other 403 (a blocked or private repo, SSO) goes on as any 4xx: `http`.
 */
async function githubAfter(ctx: PatternContext, res: Response, host: string): Promise<void> {
  const status = res.status;
  let body: string | undefined;
  if (status >= 400 && status < 500 && res.body)
    body = (await readBody(res.body, GITHUB_ERROR_PEEK_BYTES, true)).text;
  const now = ctx.now();
  const stop = githubStopFor(status, res.headers, now, body, host);
  const stops = githubStopsFor(status, res.headers, now, body, host);
  holdStop(host, stops.host);
  holdStop(ALL_GITHUB_HOSTS, stops.all);
  if (ctx.githubGuard) {
    try {
      await ctx.githubGuard.record(status, res.headers, now, body, host);
    } catch {
      // The per-process stop above still holds; the shared one is lost for this response.
      ctx.log('github guard: record failed', { status, host });
    }
  }
  if (stopsGithubHost(status, res.headers, body)) {
    await res.body?.cancel().catch(() => {});
    throw new PatternError(
      `github-budget: ${host} answered ${status}; requests to ${host} stopped until ${stop?.until ?? 'the next UTC midnight'}`,
      'github-budget',
      { status },
    );
  }
  if (isRateLimited(res)) {
    // A 503: fail the step without waiting; the queue's own backoff decides when it runs again.
    await res.body?.cancel().catch(() => {});
    throw new PatternError(`server error (${status})`, 'server', { status });
  }
}

type Once = HttpResult | { limited: { status: number; headers: Headers } };

async function once(
  ctx: PatternContext,
  st: State,
  startUrl: string,
  origin: string,
  opts: RequestOptions,
): Promise<Once> {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const onAbort = () => controller.abort();
  if (ctx.signal) {
    if (ctx.signal.aborted) controller.abort();
    else ctx.signal.addEventListener('abort', onAbort, { once: true });
  }
  // The caller's signal wins over our own timer: a cancelled step is not a slow server.
  const abortOrNetwork = (cause: unknown): PatternError => {
    if (ctx.signal?.aborted) return new PatternError('request cancelled', 'cancelled', { cause });
    if (timedOut || controller.signal.aborted)
      return new PatternError('request timed out', 'timeout', { cause });
    return new PatternError('network error', 'network', { cause });
  };
  const t0 = ctx.now().getTime();
  let url = startUrl;
  let status = 0;
  let bytes = 0;
  let releaseGithub: (() => void) | null = null;
  try {
    let sendCredential = true;
    for (let hops = 0; ; hops++) {
      if (st.count >= MAX_REQUESTS_PER_STEP)
        throw new PatternError(`more than ${MAX_REQUESTS_PER_STEP} requests in one step`, 'request-budget');
      st.count++;
      // Every hop to a GitHub host, a redirect target included, holds a slot and a reservation.
      releaseGithub?.();
      releaseGithub = null;
      // The stop key: the host, or GITHUB_CONTENTS_KEY for a file read, so its limit does not stop compare.
      const github = githubStopKeyOf(url);
      if (github) {
        try {
          releaseGithub = await githubSlot(controller.signal);
        } catch (cause) {
          throw abortOrNetwork(cause);
        }
        await githubBefore(ctx, github);
      }
      const headers = new Headers({ 'user-agent': ctx.userAgent });
      if (opts.accept) headers.set('accept', opts.accept);
      if (opts.validator) {
        if (opts.validator.startsWith('lm:')) headers.set('if-modified-since', opts.validator.slice(3));
        else headers.set('if-none-match', opts.validator);
      }
      if (opts.range) headers.set('range', `bytes=${opts.range.start}-${opts.range.end}`);
      const auth = opts.auth ?? (origin === RAW_GITHUB_ORIGIN ? GITHUB_AUTH : undefined);
      const secret = auth ? ctx.credentials?.[auth.credential] : undefined;
      if (auth && secret && sendCredential && new URL(url).origin === origin)
        headers.set(auth.header, auth.scheme ? `${auth.scheme} ${secret}` : secret);

      let res: Response;
      try {
        res = await ctx.fetch(url, {
          method: opts.method ?? 'GET',
          headers,
          redirect: 'manual',
          signal: controller.signal,
        });
      } catch (cause) {
        throw abortOrNetwork(cause);
      }
      status = res.status;
      if (github) await githubAfter(ctx, res, github);

      if (status >= 300 && status < 400 && status !== 304) {
        const loc = res.headers.get('location');
        await res.body?.cancel().catch(() => {});
        if (!loc) throw new PatternError(`redirect without location (${status})`, 'http', { status });
        if (hops >= MAX_REDIRECTS) throw new PatternError('too many redirects', 'http', { status });
        const next = new URL(loc, url);
        if (next.protocol !== 'https:' && next.protocol !== 'http:')
          throw new PatternError('redirect to a non-http URL', 'http', { status });
        if (next.origin !== origin) sendCredential = false;
        url = next.href;
        continue;
      }

      if (isRateLimited(res)) {
        await res.body?.cancel().catch(() => {});
        return { limited: { status, headers: res.headers } };
      }
      if (status === 304) {
        await res.body?.cancel().catch(() => {});
        return {
          url,
          status,
          notModified: true,
          headers: res.headers,
          text: '',
          validator: validatorOf(res.headers) ?? opts.validator ?? null,
          truncated: false,
          bytes: 0,
        };
      }
      if (status < 200 || status >= 300) {
        await res.body?.cancel().catch(() => {});
        if (status === 408 || status >= 500)
          throw new PatternError(`server error (${status})`, 'server', { status });
        throw new PatternError(`unexpected response (${status})`, 'http', { status });
      }

      const maxBytes = opts.maxBytes ?? MAX_BODY_BYTES;
      const rangeLen = opts.range ? opts.range.end - opts.range.start + 1 : undefined;
      // A 200 that ignored the Range is read only to the range length.
      const ignoredRange = rangeLen !== undefined && status === 200;
      const readLimit = ignoredRange ? (rangeLen as number) : maxBytes;
      const declared = Number(res.headers.get('content-length'));
      if (opts.method !== 'HEAD' && !ignoredRange && Number.isFinite(declared) && declared > maxBytes) {
        await res.body?.cancel().catch(() => {});
        throw new PatternError('response too large', 'too-large', { status });
      }
      let text = '';
      let truncated = false;
      if (opts.method !== 'HEAD' && res.body) {
        const read = await readBody(res.body, readLimit, ignoredRange, opts.decoder);
        text = read.text;
        bytes = read.bytes;
        truncated = read.truncated;
        if (read.overflow) throw new PatternError('response too large', 'too-large', { status });
      }
      return {
        url,
        status,
        notModified: false,
        headers: res.headers,
        text,
        validator: validatorOf(res.headers),
        truncated,
        bytes,
      };
    }
  } catch (err) {
    if (err instanceof PatternError) throw err;
    throw abortOrNetwork(err);
  } finally {
    releaseGithub?.();
    clearTimeout(timer);
    ctx.signal?.removeEventListener('abort', onAbort);
    const u = new URL(url);
    ctx.log('http', { origin: u.origin, path: u.pathname, status, bytes, ms: ctx.now().getTime() - t0 });
  }
}

async function readBody(
  body: ReadableStream<Uint8Array>,
  limit: number,
  stopAtLimit: boolean,
  decoder?: TextDecoder,
): Promise<{ text: string; bytes: number; truncated: boolean; overflow: boolean }> {
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  let overflow = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (total + value.byteLength > limit) {
      if (stopAtLimit) {
        chunks.push(value.subarray(0, limit - total));
        total = limit;
        truncated = true;
      } else {
        overflow = true;
      }
      await reader.cancel().catch(() => {});
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return {
    text: decoder ? decoder.decode(all, { stream: true }) : new TextDecoder().decode(all),
    bytes: total,
    truncated,
    overflow,
  };
}
