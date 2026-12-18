/**
 * Measures which of GitHub's reviewed advisories reach D1, with the real parser (`osv-ghsa`) and linker, in batches
 * of 5,000 as the first-load job links them. Skipped unless both are set:
 *
 *   GHAD_DIR      a checkout of github/advisory-database (`advisories/github-reviewed` is enough: a sparse clone)
 *   GHAD_STAGING  a folder of read-only staging dumps (`wrangler d1 execute … --remote --json`):
 *                   ghsa.json   SELECT source_id, vuln_key, status, published FROM advisories WHERE source='github-advisory-db'
 *                   alias.json  SELECT source_id, vuln_key FROM advisories WHERE source='alias' AND source_id LIKE 'GHSA-%'
 *                   vulns.json  SELECT key, published FROM vulns
 *
 *   GHAD_DIR=… GHAD_STAGING=… npx vitest run scripts/measure-ghsa-gap.test.ts
 *
 * The linker reads what staging holds (the vulns, GHSA and alias rows above); the cold lookup answers null, which
 * only changes the date a pre-2024 CVE's entry shows, not whether it is hot. Prints JSON to stderr: reviewed
 * advisories per published year, how many are in staging, and how many are in D1 after a reload with this code.
 */
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { it } from 'vitest';
import type { InboxRow } from '../packages/core/src/inbox.ts';
import type { ParsedRecord } from '../packages/core/src/types.ts';
import { link } from '../packages/linker/src/link.ts';
import { type LinkTable, pkOf } from '../packages/linker/src/tables.ts';
import { parse } from '../packages/parsers/src/osv-ghsa.ts';

const dir = process.env.GHAD_DIR;
const staging = process.env.GHAD_STAGING;
/** Optional: a file to write each 2024+ advisory that stays out, with the CVE it names, one JSON line each. */
const outFile = process.env.GHAD_OUT;
const BATCH = 5000;
const SINCE = '2024';

type Row = Record<string, unknown>;
const results = (file: string): Row[] =>
  (JSON.parse(readFileSync(join(staging as string, file), 'utf8')) as [{ results: Row[] }])[0].results;

function* files(root: string): Generator<string> {
  for (const e of readdirSync(root, { withFileTypes: true })) {
    const p = join(root, e.name);
    if (e.isDirectory()) yield* files(p);
    else if (e.name.endsWith('.json')) yield p;
  }
}

it.skipIf(!dir || !staging)('measures the reviewed advisories D1 holds', { timeout: 1_800_000 }, async () => {
  const tables = new Map<string, Map<string, Row>>([
    ['vulns', new Map()],
    ['advisories', new Map()],
  ]);
  const put = (table: LinkTable, row: Row) => tables.get(table)?.set(pkOf(table, row), row);
  for (const r of results('vulns.json')) put('vulns', { key: r.key, published: r.published, hot: 1 });
  const inStaging = new Set<string>();
  for (const r of results('ghsa.json')) {
    inStaging.add(String(r.source_id));
    put('advisories', { source: 'github-advisory-db', ...r });
  }
  for (const r of results('alias.json')) put('advisories', { source: 'alias', ...r });

  let n = 0;
  const deps = {
    read: async (table: string, keys: Row[]) => {
      const t = tables.get(table);
      if (!t) return [];
      return keys.flatMap((k) => {
        const hit = t.get(pkOf(table as LinkTable, k));
        return hit ? [hit] : [];
      });
    },
    lookupCold: async () => null,
    now: () => new Date('2026-12-18T12:00:00Z'),
    newId: () => `01J${String(++n).padStart(23, '0')}`,
  };

  const year = new Map<string, string>();
  const withdrawn = new Set<string>();
  const named = new Map<string, string[]>();
  const loaded = new Set<string>();
  const newRows: Record<string, number> = {};
  let failed = 0;
  let batch: ParsedRecord[] = [];
  const flush = async () => {
    if (batch.length === 0) return;
    const out = await link(batch, deps);
    batch = [];
    for (const r of out.rows as InboxRow[]) {
      const table = r.table as LinkTable;
      if (!tables.has(table) && table !== 'changes') continue;
      if (table === 'advisories' && r.row.source === 'github-advisory-db')
        loaded.add(String(r.row.source_id));
      const t = tables.get(table);
      const pk = t ? pkOf(table, r.row) : '';
      if (!t?.has(pk)) newRows[table] = (newRows[table] ?? 0) + 1;
      if (t && r.op !== 'delete') t.set(pk, r.row);
      if (t && r.op === 'delete') t.delete(pk);
    }
  };
  for (const f of files(join(dir as string, 'advisories', 'github-reviewed'))) {
    const text = readFileSync(f, 'utf8');
    const osv = JSON.parse(text) as {
      id: string;
      published?: string;
      withdrawn?: string;
      aliases?: string[];
    };
    year.set(osv.id, (osv.published ?? '').slice(0, 4));
    named.set(
      osv.id,
      (osv.aliases ?? []).filter((a) => a.startsWith('CVE-')),
    );
    if (osv.withdrawn) withdrawn.add(osv.id);
    try {
      batch.push(...(parse({ path: f, status: 'added', text }).records as ParsedRecord[]));
    } catch {
      failed++;
    }
    if (batch.length >= BATCH) await flush();
  }
  await flush();

  const byYear: Record<string, { repo: number; staging: number; after: number; withdrawn: number }> = {};
  const recent = { repo: 0, staging: 0, after: 0, missingAfter: [] as string[] };
  // The 2024+ advisories that stay out, by the CVE they name: its id year (pre-2024 or not), and withdrawn or not.
  const remainder: Record<string, number> = {};
  const outLines: string[] = [];
  for (const [id, y] of year) {
    byYear[y] ??= { repo: 0, staging: 0, after: 0, withdrawn: 0 };
    const b = byYear[y];
    const after = inStaging.has(id) || loaded.has(id);
    b.repo++;
    if (withdrawn.has(id)) b.withdrawn++;
    if (inStaging.has(id)) b.staging++;
    if (after) b.after++;
    if (y >= SINCE) {
      recent.repo++;
      if (inStaging.has(id)) recent.staging++;
      if (after) recent.after++;
      else {
        if (recent.missingAfter.length < 50) recent.missingAfter.push(id);
        const cves = named.get(id) ?? [];
        const cveYear = cves[0]?.slice(4, 8) ?? '';
        const k = `${withdrawn.has(id) ? 'withdrawn' : 'active'} ${cves.length === 0 ? 'no-cve' : cveYear < SINCE ? 'cve-pre-2024' : 'cve-2024+'}`;
        remainder[k] = (remainder[k] ?? 0) + 1;
        outLines.push(JSON.stringify({ ghsa: id, published: y, withdrawn: withdrawn.has(id), cves }));
      }
    }
  }
  if (outFile) writeFileSync(outFile, `${outLines.join('\n')}\n`);
  process.stderr.write(
    `\n${JSON.stringify(
      {
        files: year.size,
        parseFailed: failed,
        byYear,
        since2024: {
          repo: recent.repo,
          staging: recent.staging,
          stagingGapPct: +((100 * (recent.repo - recent.staging)) / recent.repo).toFixed(2),
          after: recent.after,
          afterGapPct: +((100 * (recent.repo - recent.after)) / recent.repo).toFixed(2),
          missingAfter: recent.missingAfter,
          remainder,
        },
        newRows,
      },
      null,
      1,
    )}\n`,
  );
});
