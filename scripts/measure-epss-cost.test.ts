/**
 * Measures what the epss-diff job's first run and each later day would write, with the job's own code, from
 * FIRST's dated files on disk. Skipped unless EPSS_DIR names a folder of `epss-YYYY-MM-DD.csv.gz` files:
 *
 *   EPSS_DIR=/path/to/files npx vitest run scripts/measure-epss-cost.test.ts --reporter=verbose
 *
 * The newest file is "today"; the EPSS_BACKFILL_DAYS files before it are the backfill. Prints JSON to stderr.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { it } from 'vitest';
import {
  applyEpssDay,
  EPSS_BACKFILL_DAYS,
  newEpssWrites,
  parseEpss,
} from '../e2b/jobs/src/jobs/epss-diff.ts';

const dir = process.env.EPSS_DIR;

it.skipIf(!dir)('measures the EPSS write cost', () => {
  const files = readdirSync(dir as string)
    .filter((f) => /^epss-\d{4}-\d{2}-\d{2}\.csv\.gz$/.test(f))
    .sort();
  const today = files.at(-1) as string;
  const backfill = files.slice(-(EPSS_BACKFILL_DAYS + 1), -1);
  const w = newEpssWrites(new Map());
  const perDay: Record<string, number> = {};
  for (const f of [...backfill, today]) {
    const h = w.history.length;
    const p = parseEpss(gunzipSync(readFileSync(join(dir as string, f))).toString('utf8'));
    applyEpssDay(w, p.rows);
    perDay[p.day] = w.history.length - h;
    if (f === today) {
      const keys = new Set(p.rows.map((r) => r.cve));
      for (const k of [...w.current.keys()]) if (!keys.has(k)) w.current.delete(k);
      process.stderr.write(
        `\n${JSON.stringify({
          today: p.day,
          upstreamRows: p.rows.length + p.bad,
          badRows: p.bad,
          backfillFrom: backfill[0]?.slice(5, 15),
          backfillDays: backfill.length,
          firstRunEpssRows: w.current.size,
          firstRunHistoryRows: w.history.length,
          firstRunTotal: w.current.size + w.history.length + 1,
        })}\n`,
      );
    }
  }
  // A steady day sends about twice its history count: one history row and one current row per moved CVE, plus new CVEs.
  process.stderr.write(`${JSON.stringify({ historyRowsPerDay: perDay })}\n`);
});
