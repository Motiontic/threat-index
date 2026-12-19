import { BULK_WRITE_JOB_KINDS, parseRecoverCap, recoverMeter } from '@ti/core/budget';
import { cursorInBounds, readCheckedPair } from '@ti/core/changelist';
import type { JobRequest } from '@ti/core/control';
import { feedBuiltAt } from '@ti/core/feed-cursor';
import { archiveCursor } from '@ti/core/git-archive';
import type { LoadMessage } from '@ti/core/inbox';
import { inboxManifestKey } from '@ti/core/inbox';
import { canIngest } from '@ti/core/licence';
import { jobPrefix, pendingPackageKey } from '@ti/core/r2-keys';
import { deriveJobKey, SIGNATURE_HEADER, TIMESTAMP_HEADER, verifyRequest } from '@ti/core/sign';
import { databaseFor } from '@ti/db/tables';
import { databasesFromEnv } from '@ti/db/write';
import { SOURCE_BY_ID } from '@ti/sources/registry';
import type { Context } from 'hono';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  type ApiJobKind,
  describeE2bError,
  ENABLED_JOB_KINDS,
  GLOBAL_JOB_KINDS,
  JOB_TIMEOUT_MS,
  type JobLauncher,
  launcherFromEnv,
  MAX_ACTIVE_JOBS,
  newJobId,
  parseApiBase,
  parseManifest,
  STALE_AFTER_MS,
} from '../lib/e2b';
import type { AppEnv, Bindings } from '../lib/env';
import {
  ALLOWED_EXACT_KEYS,
  allowedPrefixes,
  listPrefixError,
  MAX_UPLOAD_URLS,
  presignPut,
  r2SigningConfig,
  readKeyError,
  readPrefixes,
  UPLOAD_URL_TTL_SECONDS,
  uploadKeyError,
} from '../lib/presign';

const MAX_BODY_BYTES = 16 * 1024;
/** The largest object a sandbox may PUT through the API. */
export const MAX_OBJECT_BYTES = 50 * 1024 * 1024;
const LIST_LIMIT = 1000;
const ROWS_DEFAULT_LIMIT = 500;
const ROWS_MAX_LIMIT = 1000;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const CONTENT_TYPE = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/;
/**
 * Tables a sandbox may page (read only), with their primary keys. Hard-coded: never taken from input.
 * `fix_refs` is read by `fix-commits-backfill` and `fix-commits-backfill-cve` to compare with the rows it would send; `fix_commits` is not
 * listed (nothing in a sandbox needs it). `epss` is read by `epss-diff` only, to compare today's scores with the stored ones.
 * `package_advisories` and `affected` are read by `affected-backfill` only, one source at a time (`?source=`), so its
 * recovery pass can send exactly the rows a record lacks and delete the ranges it no longer has.
 */
export const ROW_TABLES = [
  'vulns',
  'advisories',
  'signals',
  'fix_refs',
  'epss',
  'package_advisories',
  'affected',
] as const;
type RowTable = (typeof ROW_TABLES)[number];
/** Page order. For `affected` it is the `affected_by_record` index's order (a permutation of the primary key). */
const ROW_PKS: Record<RowTable, readonly string[]> = {
  vulns: ['key'],
  advisories: ['source', 'source_id'],
  signals: ['vuln_key', 'kind', 'source', 'ref'],
  fix_refs: ['source', 'source_id', 'repo', 'ref'],
  epss: ['key'],
  package_advisories: ['source', 'source_id'],
  affected: ['source', 'source_id', 'ecosystem', 'name', 'range_no'],
};
/** Tables read only through an equality filter on `source` (and optionally `source_id`). */
const SOURCE_FILTERED: ReadonlySet<string> = new Set(['package_advisories', 'affected']);
const SOURCE_PARAM = /^[a-z0-9][a-z0-9-]{0,63}$/;
const MAX_ERROR_CHARS = 1000;
const SEND_BATCH = 100;
const ACTIVE = `('queued','starting','running')`;
export const JOB_ID = /^[0-9A-HJKMNP-TV-Z]{26}(-[0-9]{1,5})?$/;

const cursorSchema = z.object({
  kind: z.enum(['commit', 'timestamp', 'etag', 'version']),
  value: z.string().max(2048),
  etag: z.string().max(2048).optional(),
});
const jobRequestSchema = z.object({
  requestId: z.string().regex(JOB_ID),
  kind: z.enum(['first-load', 'epss-diff', 'big-file']),
  sourceId: z.string().min(1).max(100),
  reason: z.string().max(200),
  url: z
    .string()
    .max(2048)
    .refine((u) => {
      try {
        return new URL(u).protocol === 'https:';
      } catch {
        return false;
      }
    })
    .optional(),
  cursor: cursorSchema.optional(),
}) satisfies z.ZodType<JobRequest>;
const echoSchema = z.object({ kind: z.literal('echo'), reason: z.string().max(200) });
/** Jobs that read `fix_refs` and take `dryRun`. */
const FIX_BACKFILL_KINDS: ReadonlySet<string> = new Set(['fix-commits-backfill', 'fix-commits-backfill-cve']);
const globalSchema = z
  .object({
    kind: z.enum(GLOBAL_JOB_KINDS),
    reason: z.string().max(200),
    requestId: z.string().regex(JOB_ID).optional(),
    day: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/)
      .refine((d) => {
        const ms = Date.parse(`${d}T00:00:00Z`);
        return !Number.isNaN(ms) && new Date(ms).toISOString().startsWith(d);
      })
      .optional(),
    /**
     * `affected-backfill` only. `malicious`: the one-off pass that sets the malicious flag on records already
     * loaded. `recover`: re-sends the package rows load jobs dropped (pending markers, plus `jobs`), whole.
     */
    only: z.enum(['malicious', 'recover']).optional(),
    sources: z.array(z.string().min(1).max(100)).min(1).max(20).optional(),
    /** `only: 'recover'`: load jobs (by source) whose package rows to recover, on top of the pending markers. */
    jobs: z
      .record(
        z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/),
        z.array(z.string().regex(JOB_ID)).min(1).max(100),
      )
      .refine((j) => Object.keys(j).length >= 1 && Object.keys(j).length <= 20, {
        message: '1 to 20 sources',
      })
      .optional(),
    /**
     * The two fix-commit backfills, and `affected-backfill` with `only: 'recover'`: count, write nothing but
     * `jobs/<id>/counts.json`.
     */
    dryRun: z.boolean().optional(),
  })
  .refine((r) => r.kind === 'affected-backfill' || (r.only === undefined && r.sources === undefined), {
    message: 'only and sources are for affected-backfill',
  })
  .refine(
    (r) =>
      FIX_BACKFILL_KINDS.has(r.kind) ||
      (r.kind === 'affected-backfill' && r.only === 'recover') ||
      r.dryRun === undefined,
    { message: 'dryRun is for fix-commits-backfill and affected-backfill recover' },
  )
  .refine((r) => r.jobs === undefined || r.only === 'recover', { message: 'jobs needs only: recover' })
  .refine((r) => r.sources === undefined || r.only !== undefined, { message: 'sources needs only' });
const startSchema = z.union([jobRequestSchema, echoSchema, globalSchema]);
const uploadSchema = z.object({ keys: z.array(z.string()).min(1).max(MAX_UPLOAD_URLS) });
const completeSchema = z.union([
  z.object({ ok: z.literal(true) }),
  z.object({ ok: z.literal(false), error: z.string() }),
]);

interface JobRow {
  id: string;
  kind: ApiJobKind;
  source_id: string | null;
  status: string;
  sandbox_id: string | null;
  created_at: string;
  finished_at: string | null;
  manifest_key: string | null;
  error: string | null;
}

export interface InternalJobsDeps {
  launcher?: (env: Bindings) => JobLauncher | null;
  now?: () => Date;
  newId?: () => string;
  enabledKinds?: readonly ApiJobKind[];
}

type Ctx = Context<AppEnv>;

function log(
  msg: string,
  fields: {
    jobId: string;
    kind?: string;
    status?: string;
    sandboxId?: string | null;
    route?: string;
    key?: string;
  },
) {
  console.log(JSON.stringify({ msg, ...fields }));
}

export function createInternalJobsRoute(deps: InternalJobsDeps = {}) {
  const route = new Hono<AppEnv>();
  const launcherFor = deps.launcher ?? launcherFromEnv;
  const now = deps.now ?? (() => new Date());
  const enabled = deps.enabledKinds ?? ENABLED_JOB_KINDS;

  /** Runs `p` after the response. Falls back to a floating promise when there is no execution context. */
  function defer(c: Ctx, p: Promise<unknown>) {
    const safe = p.catch(() => {});
    try {
      c.executionCtx.waitUntil(safe);
    } catch {
      /* no execution context: the promise runs on its own */
    }
  }

  function killLater(c: Ctx, sandboxId: string | null | undefined, jobId: string, kind?: string) {
    if (!sandboxId) return;
    const launcher = launcherFor(c.env);
    if (!launcher) return;
    defer(
      c,
      launcher.kill(sandboxId).catch((err) => {
        console.log(
          JSON.stringify({
            msg: 'sandbox kill failed',
            jobId,
            kind,
            sandboxId,
            error: describeE2bError(err, [c.env.E2B_API_KEY]),
          }),
        );
      }),
    );
  }

  /** Reads the body (≤ 16 KiB). Returns a Response when it is too big. */
  async function readBody(c: Ctx): Promise<string | Response> {
    const len = c.req.header('content-length');
    if (len !== undefined && Number(len) > MAX_BODY_BYTES) return c.json({ error: 'body_too_large' }, 413);
    const text = await c.req.text();
    if (new TextEncoder().encode(text).length > MAX_BODY_BYTES)
      return c.json({ error: 'body_too_large' }, 413);
    return text;
  }

  async function signed(c: Ctx, key: string | undefined, body: string, path?: string): Promise<boolean> {
    return verifyRequest(
      key,
      {
        method: c.req.method,
        path: path ?? new URL(c.req.url).pathname,
        timestamp: c.req.header(TIMESTAMP_HEADER) ?? null,
        signature: c.req.header(SIGNATURE_HEADER) ?? null,
        body,
      },
      now(),
    );
  }

  /** Ops/collector key: size check, then signature. Returns the body text or a Response. */
  async function opsAuth(c: Ctx): Promise<string | Response> {
    const body = await readBody(c);
    if (body instanceof Response) return body;
    if (!(await signed(c, c.env.JOB_HMAC_SECRET || undefined, body)))
      return c.json({ error: 'invalid_signature' }, 401);
    return body;
  }

  /** Sandbox key for `:id`: size check, signature, then the id shape. */
  async function jobAuth(c: Ctx): Promise<{ id: string; body: string } | Response> {
    const body = await readBody(c);
    if (body instanceof Response) return body;
    const secret = c.env.JOB_HMAC_SECRET;
    const id = c.req.param('id') ?? '';
    const key = secret ? await deriveJobKey(secret, id) : undefined;
    if (!(await signed(c, key, body))) return c.json({ error: 'invalid_signature' }, 401);
    if (!JOB_ID.test(id)) return c.json({ error: 'invalid_job_id' }, 400);
    return { id, body };
  }

  function parseJson<T extends z.ZodType>(c: Ctx, schema: T, text: string): z.infer<T> | Response {
    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      return c.json({ error: 'invalid_body' }, 400);
    }
    const r = schema.safeParse(data);
    return r.success ? r.data : c.json({ error: 'invalid_body' }, 400);
  }

  const getRow = (c: Ctx, id: string) =>
    c.env.DB_CONTROL.prepare('SELECT * FROM jobs WHERE id = ?1').bind(id).first<JobRow>();

  async function failJob(c: Ctx, id: string, error: string): Promise<void> {
    await c.env.DB_CONTROL.prepare(
      `UPDATE jobs SET status='failed', finished_at=?2, error=?3 WHERE id=?1 AND status IN ('starting','running')`,
    )
      .bind(id, now().toISOString(), error.slice(0, MAX_ERROR_CHARS))
      .run();
  }

  // ---- Start ----
  route.post('/internal/jobs', async (c) => {
    const text = await opsAuth(c);
    if (text instanceof Response) return text;
    const req = parseJson(c, startSchema, text);
    if (req instanceof Response) return req;

    if (!enabled.includes(req.kind)) return c.json({ error: 'job_kind_not_ready' }, 501);
    let sourceId: string | null = null;
    if ('sourceId' in req) {
      const source = SOURCE_BY_ID.get(req.sourceId);
      if (!source) return c.json({ error: 'unknown_source' }, 400);
      if (!canIngest(source.licence)) return c.json({ error: 'source_not_ingestible' }, 403);
      sourceId = req.sourceId;
    }
    if ('sources' in req && req.sources) {
      for (const id of req.sources)
        if (!SOURCE_BY_ID.has(id)) return c.json({ error: 'unknown_source' }, 400);
    }
    if ('jobs' in req && req.jobs) {
      for (const id of Object.keys(req.jobs))
        if (!SOURCE_BY_ID.has(id)) return c.json({ error: 'unknown_source' }, 400);
    }
    const launcher = launcherFor(c.env);
    const apiBase = parseApiBase(c.env.API_BASE);
    if (!launcher || !apiBase) return c.json({ error: 'e2b_not_configured' }, 503);

    const db = c.env.DB_CONTROL;
    const stale = await db
      .prepare(
        `UPDATE jobs SET status='timed_out', finished_at=?1, error='timed out' WHERE status IN ${ACTIVE} AND created_at < ?2 RETURNING id, kind, sandbox_id`,
      )
      .bind(now().toISOString(), new Date(now().getTime() - STALE_AFTER_MS).toISOString())
      .all<{ id: string; kind: string; sandbox_id: string | null }>();
    for (const s of stale.results) {
      log('job timed out', { jobId: s.id, kind: s.kind, status: 'timed_out', sandboxId: s.sandbox_id });
      killLater(c, s.sandbox_id, s.id, s.kind);
    }

    // A `running` job of this kind past the job time limit never reported: failed, so it cannot block this one.
    const hung = await db
      .prepare(
        `UPDATE jobs SET status='failed', finished_at=?1, error='timed out' WHERE status='running' AND kind=?2 AND source_id IS ?3 AND created_at < ?4 RETURNING id, sandbox_id`,
      )
      .bind(now().toISOString(), req.kind, sourceId, new Date(now().getTime() - JOB_TIMEOUT_MS).toISOString())
      .all<{ id: string; sandbox_id: string | null }>();
    for (const s of hung.results) {
      log('job timed out', { jobId: s.id, kind: req.kind, status: 'failed', sandboxId: s.sandbox_id });
      killLater(c, s.sandbox_id, s.id, req.kind);
    }

    const freshId = deps.newId ?? (() => newJobId(now()));
    let id = 'requestId' in req && req.requestId ? req.requestId : freshId();
    const existing = (row: Pick<JobRow, 'id' | 'status'>) =>
      c.json({ jobId: row.id, status: row.status, existing: true }, 200);

    let same = await getRow(c, id);
    // Its request id is taken by the row just failed above, so the new job gets a fresh id.
    if (same && hung.results.some((h) => h.id === same?.id)) {
      id = freshId();
      same = null;
    }
    if (same) return existing(same);
    const ins = await db
      .prepare(
        `INSERT INTO jobs (id, kind, source_id, status, created_at)
         SELECT ?1, ?2, ?3, 'starting', ?4
         WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE kind = ?2 AND source_id IS ?3 AND status IN ${ACTIVE})
           AND (SELECT COUNT(*) FROM jobs WHERE status IN ${ACTIVE}) < ?5`,
      )
      .bind(id, req.kind, sourceId, now().toISOString(), MAX_ACTIVE_JOBS)
      .run();
    if (ins.meta.changes === 0) {
      const again = await getRow(c, id);
      if (again) return existing(again);
      const active = await db
        .prepare(
          `SELECT id, status FROM jobs WHERE kind = ?1 AND source_id IS ?2 AND status IN ${ACTIVE} LIMIT 1`,
        )
        .bind(req.kind, sourceId)
        .first<{ id: string; status: string }>();
      if (active) return existing(active);
      return c.json({ error: 'too_many_jobs' }, 429);
    }

    const fail = async (error: string, sandboxId?: string) => {
      await failJob(c, id, error);
      log('job launch failed', { jobId: id, kind: req.kind, status: 'failed', sandboxId });
      killLater(c, sandboxId, id, req.kind);
      return c.json({ error: 'launch_failed', jobId: id }, 502);
    };

    try {
      const { kind: _k, ...rest } = req;
      // The source's stored cursor: where an update (`big-file`) starts reading from.
      let from: { kind: string; value: string; etag?: string } | undefined;
      if (sourceId) {
        const row = await db
          .prepare(`SELECT kind, value, etag FROM cursors WHERE source_id = ?1`)
          .bind(sourceId)
          .first<{ kind: string; value: string; etag: string | null }>();
        if (row) from = { kind: row.kind, value: row.value, ...(row.etag ? { etag: row.etag } : {}) };
      }
      // A git first load started by hand (start-job) carries no target cursor; it gets the one a scheduled load of
      // the same archive sends, so the next tick reads changes from that commit instead of loading it all again.
      const repo = sourceId ? SOURCE_BY_ID.get(sourceId)?.pull?.git?.repo : undefined;
      const derived =
        req.kind === 'first-load' && repo && 'url' in req && req.url && !('cursor' in req && req.cursor)
          ? archiveCursor(repo, req.url)
          : null;
      // The recovery pass's cap is this environment's, never the caller's. It also needs the meter as it starts and
      // the reserve for the rest of the day's normal writes (measured over the last days), so that it and the feeds
      // stay under the watchdog line together (e2b/jobs/src/jobs/affected-recover.ts). Set last: they win.
      let recoverLimits: { dailyWriteCap: number; meterAtStart: number; steadyReserve: number } | undefined;
      if (req.kind === 'affected-backfill' && 'only' in req && req.only === 'recover') {
        const { cap, invalid } = parseRecoverCap(c.env.AFFECTED_RECOVER_DAILY_CAP);
        if (invalid) log('recover_cap_invalid', { jobId: id, kind: req.kind }); // never the value itself
        const meter = await recoverMeter(c.env.DB_CONTROL, now());
        recoverLimits = {
          dailyWriteCap: cap,
          meterAtStart: meter.meterAtStart,
          steadyReserve: meter.reserve.reserve,
        };
        console.log(
          JSON.stringify({
            msg: 'recover_reserve',
            jobId: id,
            meterAtStart: meter.meterAtStart,
            reserve: meter.reserve.reserve,
            percentile: meter.reserve.percentile,
            days: meter.reserve.days,
          }),
        );
      }
      await c.env.BUCKET.put(
        `${jobPrefix(id)}request.json`,
        JSON.stringify({
          kind: req.kind,
          ...rest,
          ...(derived ? { cursor: derived } : {}),
          ...(from ? { from } : {}),
          ...recoverLimits,
        }),
      );
    } catch {
      return fail('could not store the request');
    }

    let sandboxId: string | undefined;
    try {
      const sandbox = await launcher.create({
        timeoutMs: JOB_TIMEOUT_MS,
        metadata: { jobId: id, kind: req.kind },
      });
      sandboxId = sandbox.sandboxId;
      const up = await db
        .prepare(`UPDATE jobs SET status='running', sandbox_id=?2 WHERE id=?1 AND status='starting'`)
        .bind(id, sandboxId)
        .run();
      if (up.meta.changes === 0) return fail('job no longer starting', sandboxId);
      await sandbox.start({
        id,
        kind: req.kind,
        ...(sourceId ? { sourceId } : {}),
        ...('url' in req && req.url ? { url: req.url } : {}),
        ...('day' in req && req.day ? { day: req.day } : {}),
        apiBase,
        hmac: await deriveJobKey(c.env.JOB_HMAC_SECRET, id),
      });
    } catch (err) {
      return fail(describeE2bError(err, [c.env.E2B_API_KEY, c.env.JOB_HMAC_SECRET]), sandboxId);
    }
    log('job started', { jobId: id, kind: req.kind, status: 'running', sandboxId });
    return c.json({ jobId: id, status: 'running' }, 201);
  });

  // ---- Status ----
  route.get('/internal/jobs/:id', async (c) => {
    const body = await opsAuth(c);
    if (body instanceof Response) return body;
    const id = c.req.param('id');
    if (!JOB_ID.test(id)) return c.json({ error: 'invalid_job_id' }, 400);
    const row = await getRow(c, id);
    if (!row) return c.json({ error: 'not_found' }, 404);
    return c.json({
      jobId: row.id,
      kind: row.kind,
      sourceId: row.source_id,
      status: row.status,
      sandboxId: row.sandbox_id,
      createdAt: row.created_at,
      finishedAt: row.finished_at,
      manifestKey: row.manifest_key,
      error: row.error,
    });
  });

  // ---- Upload URLs ----
  route.post('/internal/jobs/:id/upload-urls', async (c) => {
    const auth = await jobAuth(c);
    if (auth instanceof Response) return auth;
    const body = parseJson(c, uploadSchema, auth.body);
    if (body instanceof Response) return body;
    const row = await getRow(c, auth.id);
    if (!row) return c.json({ error: 'not_found' }, 404);
    if (row.status !== 'running') return c.json({ error: 'job_not_running' }, 409);
    const prefixes = allowedPrefixes(row.kind, row.id, row.source_id);
    const exact = ALLOWED_EXACT_KEYS[row.kind] ?? [];
    for (const key of body.keys) {
      if (uploadKeyError(key, prefixes, exact) !== null) return c.json({ error: 'invalid_key', key }, 400);
    }
    const cfg = r2SigningConfig(c.env);
    if (!cfg) return c.json({ error: 'r2_not_configured' }, 503);
    const urls = await Promise.all(body.keys.map(async (key) => ({ key, url: await presignPut(cfg, key) })));
    return c.json({ expiresInSeconds: UPLOAD_URL_TTL_SECONDS, urls });
  });

  // ---- Complete ----
  route.post('/internal/jobs/:id/complete', async (c) => {
    const auth = await jobAuth(c);
    if (auth instanceof Response) return auth;
    const body = parseJson(c, completeSchema, auth.body);
    if (body instanceof Response) return body;
    const { id } = auth;
    const row = await getRow(c, id);
    if (!row) return c.json({ error: 'not_found' }, 404);
    if (row.status === 'complete' || row.status === 'failed')
      return c.json({ jobId: id, status: row.status, queued: 0, repeated: true });
    if (row.status !== 'running') return c.json({ error: 'job_not_running' }, 409);

    if (!body.ok) {
      await failJob(c, id, body.error.slice(0, MAX_ERROR_CHARS));
      log('job failed', { jobId: id, kind: row.kind, status: 'failed', sandboxId: row.sandbox_id });
      killLater(c, row.sandbox_id, id, row.kind);
      return c.json({ jobId: id, status: 'failed', queued: 0 });
    }

    const manifestKey = inboxManifestKey(id);
    const obj = await c.env.BUCKET.get(manifestKey);
    const parsed = obj ? parseManifest(await obj.text(), id, row.kind) : { error: 'manifest missing' };
    if ('error' in parsed) {
      await failJob(c, id, `invalid_manifest: ${parsed.error}`);
      log('job failed', { jobId: id, kind: row.kind, status: 'failed', sandboxId: row.sandbox_id });
      killLater(c, row.sandbox_id, id, row.kind);
      return c.json({ error: 'invalid_manifest' }, 400);
    }

    const badCursor = async () => {
      await failJob(c, id, 'invalid_manifest: bad cursor');
      log('job failed', { jobId: id, kind: row.kind, status: 'failed', sandboxId: row.sandbox_id });
      killLater(c, row.sandbox_id, id, row.kind);
      return c.json({ error: 'invalid_manifest' }, 400);
    };
    // A partial cursor from the job is checked before anything is queued: it must lie inside the planned window.
    // Only a change-list `big-file` update stops short, and only a feed first load (`firstLoad.asOf`) reports
    // the time its feed was built, so no other kind may send one.
    const partial = parsed.manifest.cursor;
    const feedLoad =
      row.kind === 'first-load' &&
      !!row.source_id &&
      !!SOURCE_BY_ID.get(row.source_id)?.pull?.since?.firstLoad?.asOf;
    if (partial && (!row.source_id || (row.kind !== 'big-file' && !feedLoad))) return badCursor();
    let nextCursor: z.infer<typeof cursorSchema> | undefined;
    if (row.source_id) {
      const reqObj = await c.env.BUCKET.get(`${jobPrefix(id)}request.json`);
      let request: unknown;
      if (reqObj) {
        try {
          request = JSON.parse(await reqObj.text());
        } catch {
          request = undefined;
        }
      }
      // The target, parsed on its own as before: a `from` of any shape or size must not stop it being stored.
      const r = z.object({ cursor: cursorSchema.optional() }).safeParse(request);
      nextCursor = r.success ? r.data.cursor : undefined;
      if (partial && feedLoad) {
        // The feed's build time: the first incremental run asks for changes from there, so nothing
        // after the snapshot is skipped and nothing before it is read again.
        const at = feedBuiltAt(partial.value, now().getTime());
        if (!at) return badCursor();
        nextCursor = { kind: 'timestamp', value: at };
      } else if (partial) {
        const f = z
          .object({ from: z.object({ kind: z.literal('timestamp'), value: z.string() }) })
          .safeParse(request);
        const start = f.success ? readCheckedPair(f.data.from.value) : null;
        const to = nextCursor?.kind === 'timestamp' ? readCheckedPair(nextCursor.value) : null;
        const reached = readCheckedPair(partial.value);
        if (!to || !start || !reached || !cursorInBounds(reached, start, to)) return badCursor();
        // Store the checked pair, re-serialised, with no etag: the next run's `check` must not answer
        // `unchanged` from the list's validator.
        nextCursor = { kind: 'timestamp', value: JSON.stringify(reached) };
      }
    }

    // A load job that left package rows out says so in `jobs/<id>/package-drop.json`. The API, not the sandbox, writes
    // the pending marker the recovery pass reads (key and contents from the job row), before anything is queued:
    // a failed write fails this call, the job retries it, and no drop goes unrecorded.
    if ((row.kind === 'first-load' || row.kind === 'big-file') && row.source_id) {
      const drop = await c.env.BUCKET.get(`${jobPrefix(id)}package-drop.json`);
      if (drop) {
        let rows: number | null = null;
        try {
          const v = (JSON.parse(await drop.text()) as { rows?: unknown }).rows;
          if (typeof v === 'number' && Number.isInteger(v) && v >= 0) rows = v;
        } catch {
          rows = null;
        }
        try {
          await c.env.BUCKET.put(
            pendingPackageKey(row.source_id, id),
            JSON.stringify({ source: row.source_id, job: id, kind: row.kind, rows, at: now().toISOString() }),
          );
        } catch {
          log('pending marker failed', {
            jobId: id,
            kind: row.kind,
            status: 'running',
            sandboxId: row.sandbox_id,
          });
          return c.json({ error: 'bucket_unavailable' }, 503);
        }
        log('package rows pending', { jobId: id, kind: row.kind, key: pendingPackageKey(row.source_id, id) });
      }
    }

    // Priority, and whether the chunk is a backfill's (counted apart in `bulk_writes`, so ti-api can measure the
    // normal writes the recovery pass leaves room for), come from the job's kind, never from the manifest.
    const priority = row.kind === 'first-load' ? 'first-load' : 'steady';
    const bulk = priority === 'steady' && BULK_WRITE_JOB_KINDS.includes(row.kind);
    const messages = parsed.manifest.chunks.map((ch): { body: LoadMessage } => ({
      body: {
        jobId: id,
        chunkKey: ch.key,
        rows: ch.rows,
        priority,
        ...(bulk ? { bulk: true as const } : {}),
      },
    }));
    try {
      for (let i = 0; i < messages.length; i += SEND_BATCH)
        await c.env.LOAD.sendBatch(messages.slice(i, i + SEND_BATCH));
    } catch {
      log('queue send failed', { jobId: id, kind: row.kind, status: 'running', sandboxId: row.sandbox_id });
      return c.json({ error: 'queue_unavailable' }, 503);
    }

    // The cursor moves only now, after every message is out.
    if (row.source_id) {
      if (nextCursor) {
        await c.env.DB_CONTROL.prepare(
          `INSERT INTO cursors (source_id, kind, value, etag, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
           ON CONFLICT(source_id) DO UPDATE SET kind=excluded.kind, value=excluded.value, etag=excluded.etag, updated_at=excluded.updated_at`,
        )
          .bind(
            row.source_id,
            nextCursor.kind,
            nextCursor.value,
            nextCursor.etag ?? null,
            now().toISOString(),
          )
          .run();
      }
    }

    await c.env.DB_CONTROL.prepare(
      `UPDATE jobs SET status='complete', finished_at=?2, manifest_key=?3 WHERE id=?1 AND status='running'`,
    )
      .bind(id, now().toISOString(), manifestKey)
      .run();
    log('job complete', { jobId: id, kind: row.kind, status: 'complete', sandboxId: row.sandbox_id });
    killLater(c, row.sandbox_id, id, row.kind);
    return c.json({ jobId: id, status: 'complete', queued: messages.length });
  });

  // ---- Data routes (sandbox key; the signed path includes the query) ----
  const rawTarget = (c: Ctx) => {
    const u = new URL(c.req.url);
    return { pathname: u.pathname, target: u.pathname + u.search };
  };

  /**
   * Signature over `pathname + search` and `signedBody`, the id shape, no `%` in the path, and a `running`
   * job row. Returns the row, or the Response that refuses the call.
   */
  async function dataAuth(c: Ctx, signedBody: string): Promise<JobRow | Response> {
    const id = c.req.param('id') ?? '';
    const secret = c.env.JOB_HMAC_SECRET;
    const key = secret ? await deriveJobKey(secret, id) : undefined;
    const { pathname, target } = rawTarget(c);
    if (!(await signed(c, key, signedBody, target))) return c.json({ error: 'invalid_signature' }, 401);
    if (!JOB_ID.test(id)) return c.json({ error: 'invalid_job_id' }, 400);
    if (pathname.includes('%')) return c.json({ error: 'invalid_key' }, 400);
    const row = await getRow(c, id);
    if (!row) return c.json({ error: 'not_found' }, 404);
    if (row.status !== 'running') return c.json({ error: 'job_not_running' }, 409);
    return row;
  }

  /** The object key from the raw path: everything after `/objects/`. */
  const objectKey = (c: Ctx): string => {
    const { pathname } = rawTarget(c);
    const marker = '/objects/';
    const at = pathname.indexOf(marker);
    return at < 0 ? '' : pathname.slice(at + marker.length);
  };

  route.put('/internal/jobs/:id/objects/*', async (c) => {
    const digest = c.req.header('x-ti-content-sha256') ?? '';
    const auth = await dataAuth(c, digest);
    if (auth instanceof Response) return auth;
    const key = objectKey(c);
    const prefixes = allowedPrefixes(auth.kind, auth.id, auth.source_id);
    if (uploadKeyError(key, prefixes, ALLOWED_EXACT_KEYS[auth.kind] ?? []) !== null) {
      log('object put refused', { jobId: auth.id, route: 'put-object', key, status: 'invalid_key' });
      return c.json({ error: 'invalid_key' }, 400);
    }
    const lengthHeader = c.req.header('content-length');
    if (lengthHeader === undefined || !/^\d{1,15}$/.test(lengthHeader))
      return c.json({ error: 'length_required' }, 411);
    if (Number(lengthHeader) > MAX_OBJECT_BYTES) return c.json({ error: 'body_too_large' }, 413);
    if (!SHA256_HEX.test(digest)) return c.json({ error: 'invalid_checksum' }, 400);
    const contentTypeHeader = c.req.header('content-type') ?? '';
    const contentType = CONTENT_TYPE.test(contentTypeHeader) ? contentTypeHeader : 'application/octet-stream';
    try {
      // The body is streamed straight to R2, which checks the digest: the Worker hashes nothing.
      const stored = await c.env.BUCKET.put(key, c.req.raw.body ?? new Uint8Array(0), {
        sha256: digest,
        httpMetadata: { contentType },
      });
      log('object put', { jobId: auth.id, route: 'put-object', key, status: 'ok' });
      return c.json({ key, size: stored?.size ?? Number(lengthHeader) });
    } catch (err) {
      const message = err instanceof Error ? err.message : '';
      if (/checksum|sha-?256|did not match|10037/i.test(message)) {
        log('object put refused', { jobId: auth.id, route: 'put-object', key, status: 'checksum_mismatch' });
        return c.json({ error: 'checksum_mismatch' }, 400);
      }
      log('object put failed', { jobId: auth.id, route: 'put-object', key, status: 'storage_error' });
      return c.json({ error: 'storage_error' }, 502);
    }
  });

  /** Removes an object this job could have written (same key rules as put), so a failed load can undo its parts. */
  route.delete('/internal/jobs/:id/objects/*', async (c) => {
    const auth = await dataAuth(c, '');
    if (auth instanceof Response) return auth;
    const key = objectKey(c);
    const prefixes = allowedPrefixes(auth.kind, auth.id, auth.source_id);
    if (uploadKeyError(key, prefixes, ALLOWED_EXACT_KEYS[auth.kind] ?? []) !== null) {
      log('object delete refused', { jobId: auth.id, route: 'delete-object', key, status: 'invalid_key' });
      return c.json({ error: 'invalid_key' }, 400);
    }
    try {
      await c.env.BUCKET.delete(key);
    } catch {
      log('object delete failed', { jobId: auth.id, route: 'delete-object', key, status: 'storage_error' });
      return c.json({ error: 'storage_error' }, 502);
    }
    log('object delete', { jobId: auth.id, route: 'delete-object', key, status: 'ok' });
    return c.json({ key });
  });

  route.get('/internal/jobs/:id/objects/*', async (c) => {
    const auth = await dataAuth(c, '');
    if (auth instanceof Response) return auth;
    const key = objectKey(c);
    if (readKeyError(key, readPrefixes(auth.id)) !== null) {
      log('object get refused', { jobId: auth.id, route: 'get-object', key, status: 'invalid_key' });
      return c.json({ error: 'invalid_key' }, 400);
    }
    const obj = await c.env.BUCKET.get(key);
    if (!obj) return c.json({ error: 'not_found' }, 404);
    log('object get', { jobId: auth.id, route: 'get-object', key, status: 'ok' });
    return new Response(obj.body, {
      headers: {
        'content-type': obj.httpMetadata?.contentType ?? 'application/octet-stream',
        'content-length': String(obj.size),
      },
    });
  });

  route.get('/internal/jobs/:id/list', async (c) => {
    const auth = await dataAuth(c, '');
    if (auth instanceof Response) return auth;
    const prefix = c.req.query('prefix') ?? '';
    const cursor = c.req.query('cursor');
    if (
      listPrefixError(prefix, readPrefixes(auth.id)) !== null ||
      (cursor !== undefined && cursor.length > 2048)
    ) {
      log('list refused', { jobId: auth.id, route: 'list', key: prefix, status: 'invalid_key' });
      return c.json({ error: 'invalid_key' }, 400);
    }
    const page = await c.env.BUCKET.list({ prefix, ...(cursor ? { cursor } : {}), limit: LIST_LIMIT });
    log('list', { jobId: auth.id, route: 'list', key: prefix, status: 'ok' });
    return c.json({
      objects: page.objects.map((o) => ({ key: o.key, size: o.size })),
      cursor: page.truncated ? page.cursor : null,
    });
  });

  const b64url = {
    encode: (values: unknown[]) =>
      btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(values))))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, ''),
    decode: (text: string): unknown => {
      if (!/^[A-Za-z0-9_-]{1,2048}$/.test(text)) throw new Error('bad cursor');
      const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
      return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (ch) => ch.charCodeAt(0))));
    },
  };

  route.get('/internal/jobs/:id/rows/:table', async (c) => {
    const auth = await dataAuth(c, '');
    if (auth instanceof Response) return auth;
    if (auth.kind === 'echo') return c.json({ error: 'not_allowed' }, 403);
    const table = c.req.param('table');
    const invalid = () => {
      log('rows refused', {
        jobId: auth.id,
        route: 'rows',
        key: table.slice(0, 40),
        status: 'invalid_query',
      });
      return c.json({ error: 'invalid_query' }, 400);
    };
    if (!(ROW_TABLES as readonly string[]).includes(table)) return invalid();
    // fix_refs is read only by the job that compares against it (S3, security review).
    if (table === 'fix_refs' && !FIX_BACKFILL_KINDS.has(auth.kind))
      return c.json({ error: 'not_allowed' }, 403);
    if (table === 'epss' && auth.kind !== 'epss-diff') return c.json({ error: 'not_allowed' }, 403);
    const filtered = SOURCE_FILTERED.has(table);
    if (filtered && auth.kind !== 'affected-backfill') return c.json({ error: 'not_allowed' }, 403);
    const source = c.req.query('source');
    const sourceId = c.req.query('source_id');
    if (filtered) {
      if (source === undefined || !SOURCE_PARAM.test(source)) return invalid();
      if (sourceId !== undefined && (sourceId.length < 1 || sourceId.length > 256)) return invalid();
    } else if (source !== undefined || sourceId !== undefined) return invalid();
    const pk = ROW_PKS[table as RowTable];
    const limitText = c.req.query('limit');
    let limit = ROWS_DEFAULT_LIMIT;
    if (limitText !== undefined) {
      if (!/^\d{1,5}$/.test(limitText)) return invalid();
      limit = Number(limitText);
      if (limit < 1 || limit > ROWS_MAX_LIMIT) return invalid();
    }
    let after: (string | number | null)[] | null = null;
    const afterText = c.req.query('after');
    if (afterText) {
      try {
        const v = b64url.decode(afterText);
        if (
          !Array.isArray(v) ||
          v.length !== pk.length ||
          !v.every((x) => typeof x === 'string' || (typeof x === 'number' && Number.isFinite(x)))
        )
          return invalid();
        after = v;
      } catch {
        return invalid();
      }
    }
    const db = databasesFromEnv(c.env as unknown as Record<string, unknown>)[databaseFor(table)];
    if (!db) return c.json({ error: 'database_unavailable' }, 503);
    const cols = pk.join(', ');
    const terms: string[] = [];
    const binds: unknown[] = [];
    if (filtered) {
      terms.push('source = ?');
      binds.push(source);
      if (sourceId !== undefined) {
        terms.push('source_id = ?');
        binds.push(sourceId);
      }
    }
    if (after) {
      terms.push(`(${cols}) > (${pk.map(() => '?').join(', ')})`);
      binds.push(...after);
    }
    const where = terms.length > 0 ? ` WHERE ${terms.join(' AND ')}` : '';
    const result = await db
      .prepare(`SELECT * FROM ${table}${where} ORDER BY ${cols} LIMIT ?`)
      .bind(...binds, limit)
      .all<Record<string, unknown>>();
    const rows = result.results;
    const last = rows[rows.length - 1];
    const next = rows.length >= limit && last ? b64url.encode(pk.map((col) => last[col] ?? null)) : null;
    log('rows', { jobId: auth.id, route: 'rows', key: table, status: 'ok' });
    return c.json({ rows, next });
  });

  return route;
}

export default createInternalJobsRoute();
