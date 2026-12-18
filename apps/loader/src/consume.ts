import { parseFirstLoadCap } from '@ti/core/budget';
import { inboxChunkKey, type LoadMessage, MAX_ROWS_PER_CHUNK } from '@ti/core/inbox';
import { dropNoOpRows } from '@ti/db/no-op';
import { RowValidationError, WriteLimitError } from '@ti/db/plan';
import { DataWriteError, databasesFromEnv, writeRows } from '@ti/db/write';
import { CorruptChunkError, readChunk } from './chunk';
import { deferDelaySeconds, LOADER_MAX_RETRIES, retryDelaySeconds } from './delays';
import { recordLoadFailure } from './failure';
import { deriveFixCommitsFor, fixKeysTouched } from './fix-commits';

/** ti-loader. See docs/IMPLEMENTATION_PLAN.md §7. One message = one inbox chunk (≤ 500 rows). */
export interface Env {
  DB_CONTROL: D1Database;
  DB_VULNS: D1Database;
  DB_ADVISORIES: D1Database;
  DB_SIGNALS: D1Database;
  DB_WORLD: D1Database;
  BUCKET: R2Bucket;
  LOAD: Queue<LoadMessage>;
  /**
   * The daily first-load write cap for this environment, a whole number from 10,000 to 50,000,000. Unset means
   * 1,000,000 (production sets nothing); a bad value falls back to 1,000,000 and logs `first_load_cap_invalid`.
   */
  FIRST_LOAD_DAILY_CAP?: string;
}

const JOB_ID = /^[A-Za-z0-9_-]{1,64}$/;
const CHUNK_KEY = /^inbox\/[^/]+\/(0|[1-9][0-9]*)\.ndjson\.gz$/;

/** One JSON object per line. Never put row contents in `fields`. */
function log(event: string, fields: Record<string, unknown>): void {
  console.log(JSON.stringify({ event, ...fields }));
}

/** Returns the checked body, or undefined. A bad body must never lead to an R2 access. */
function checkBody(body: unknown): LoadMessage | undefined {
  if (typeof body !== 'object' || body === null) return undefined;
  const { jobId, chunkKey, rows, priority } = body as Record<string, unknown>;
  if (typeof jobId !== 'string' || !JOB_ID.test(jobId)) return undefined;
  if (typeof chunkKey !== 'string') return undefined;
  const m = CHUNK_KEY.exec(chunkKey);
  if (!m || chunkKey !== inboxChunkKey(jobId, Number(m[1]))) return undefined;
  if (!Number.isInteger(rows) || (rows as number) < 1 || (rows as number) > MAX_ROWS_PER_CHUNK)
    return undefined;
  if (priority !== 'steady' && priority !== 'first-load') return undefined;
  return { jobId, chunkKey, rows: rows as number, priority };
}

/** Errors that no retry will fix: the chunk or its rows are bad. */
function corruptReason(err: unknown): string | undefined {
  if (err instanceof CorruptChunkError || err instanceof RowValidationError || err instanceof WriteLimitError)
    return err.message;
  // Only a data-row statement can say the rows are bad; a constraint error from the budget or control
  // statements is a fault in our own bookkeeping and is retried.
  if (!(err instanceof DataWriteError)) return undefined;
  const text = err.message;
  const at = text.indexOf('constraint failed');
  // SQLite names the constraint, never the value.
  if (at !== -1) return text.slice(Math.max(0, at - 12), at + 200);
  return undefined;
}

export async function consume(batch: MessageBatch<LoadMessage>, env: Env): Promise<void> {
  // Read once per invocation, so every chunk in it is held to the same line.
  const { cap: firstLoadCap, invalid } = parseFirstLoadCap(env.FIRST_LOAD_DAILY_CAP);
  if (invalid) log('first_load_cap_invalid', { using: firstLoadCap }); // never the value itself
  for (const msg of batch.messages) {
    await consumeOne(msg, env, firstLoadCap);
  }
}

async function consumeOne(msg: Message<LoadMessage>, env: Env, firstLoadCap: number): Promise<void> {
  const body = checkBody(msg.body);
  if (!body) {
    log('load_bad_message', { reason: 'body failed validation' });
    msg.ack();
    return;
  }
  const { jobId, chunkKey, priority } = body;
  const now = new Date();
  try {
    const object = await env.BUCKET.get(chunkKey);
    if (!object) {
      log('load_missing', { jobId, chunkKey });
      msg.ack();
      return;
    }
    const sent = await readChunk(object, body.rows);
    const dbs = databasesFromEnv(env as unknown as Record<string, unknown>);
    // A sandbox cannot read what is stored, so its chunk may repeat rows D1 already holds (a re-sent archive's
    // ADP rows, a record's unchanged package ranges). Dropped here, before they are written or metered.
    const { rows, dropped } = await dropNoOpRows(dbs, sent);
    // Read before the write: deletes carry no vuln_key, and an upsert may move a record to a new key.
    const fixKeys = await fixKeysTouched(dbs, rows);
    const result = await writeRows(dbs, rows, { priority, now, firstLoadCap });
    if (result.deferred) {
      // A fresh message, not msg.retry(): a first load lasts about two weeks, so retries would use up
      // max_retries and could outlive message retention.
      const delaySeconds = deferDelaySeconds(now);
      await env.LOAD.send(body, { delaySeconds });
      log('load_deferred', { jobId, chunkKey, rows: rows.length, delaySeconds });
      msg.ack();
      return;
    }
    // fix_commits follows the chunk's fix_refs. A failure here retries the chunk; every write is idempotent.
    const fixes = fixKeys.length > 0 ? await deriveFixCommitsFor(dbs, fixKeys) : null;
    await env.BUCKET.delete(chunkKey);
    log('load_ok', {
      jobId,
      chunkKey,
      rows: rows.length,
      ...(rows.length < sent.length ? { sent: sent.length, unchanged: dropped } : {}),
      written: result.written,
      statements: result.statements,
      ...(fixes
        ? {
            fixKeys: fixes.keys,
            fixUpserts: fixes.upserts,
            fixDeletes: fixes.deletes,
            fixRounds: fixes.rounds,
          }
        : {}),
    });
    msg.ack();
  } catch (err) {
    await handleError(msg, env, body, err, now);
  }
}

async function handleError(
  msg: Message<LoadMessage>,
  env: Env,
  body: LoadMessage,
  err: unknown,
  now: Date,
): Promise<void> {
  const { jobId, chunkKey } = body;
  const corrupt = corruptReason(err);
  const lastDelivery = msg.attempts > LOADER_MAX_RETRIES;
  const reason = corrupt ?? (err instanceof Error ? `${err.name}: ${err.message}` : 'unknown error');
  if (corrupt !== undefined) {
    try {
      await recordLoadFailure(env.DB_CONTROL, jobId, `${chunkKey}: ${corrupt}`, now);
      log('load_failed', { jobId, chunkKey, reason: corrupt });
      msg.ack(); // keep the chunk in R2 for inspection; no retry
      return;
    } catch (recordErr) {
      if (lastDelivery) {
        // The message is gone after this; leave a record in the log at least.
        log('load_failed', { jobId, chunkKey, reason: corrupt, recordError: String(recordErr) });
        msg.ack();
        return;
      }
      // Couldn't record it: retry, so the failure isn't lost.
      log('load_retry', { jobId, chunkKey, reason: 'could not record failure', error: String(recordErr) });
      msg.retry({ delaySeconds: retryDelaySeconds(msg.attempts) });
      return;
    }
  }
  if (lastDelivery) {
    // Last delivery and no dead-letter queue: after this the message is gone.
    let recordError: string | undefined;
    try {
      await recordLoadFailure(
        env.DB_CONTROL,
        jobId,
        `${chunkKey}: gave up after ${msg.attempts} tries: ${reason}`,
        now,
      );
    } catch (recordErr) {
      recordError = String(recordErr);
    }
    log('load_failed', {
      jobId,
      chunkKey,
      reason: `gave up after ${msg.attempts} tries: ${reason}`,
      ...(recordError ? { recordError } : {}),
    });
    msg.ack();
    return;
  }
  const delaySeconds = retryDelaySeconds(msg.attempts);
  log('load_retry', { jobId, chunkKey, attempts: msg.attempts, delaySeconds, error: reason });
  msg.retry({ delaySeconds });
}
