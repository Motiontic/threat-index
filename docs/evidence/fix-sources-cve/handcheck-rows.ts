/**
 * Hand-check population (SPEC fix-sources-cve E): the fix_commits rows the new parsers would add, derived together
 * with the advisory rows already on staging. Not part of the bundle.
 * Usage: node --experimental-strip-types _handcheck-rows.ts <data-dir> <fix_commits-dump.json> <out.jsonl>
 */
import { createReadStream, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createGunzip } from 'node:zlib';
import { deriveFixCommits, type FixRefRow } from '@ti/core/fix-commits';
import type { AdvisoryRecord } from '@ti/core/types';
import { fixRefRows } from '@ti/linker/fixes';
import { parseCveRecord } from '@ti/parsers/cve-json5';
import { patchFixesOf } from '@ti/parsers/fixes';
import { parseNvd } from '@ti/parsers/nvd';
import { feedItems } from './jobs/fix-commits-backfill-cve.ts';

const [dataDir, dumpPath, outPath] = process.argv.slice(2) as [string, string, string];
const rows: FixRefRow[] = [];
const dates = new Map<string, { published?: string; modified: string }>();
const adv = (recs: unknown[], s: string) =>
  recs.find((r) => (r as AdvisoryRecord).source === s && 'sourceId' in (r as object)) as AdvisoryRecord | undefined;
const stats: Record<string, number> = { nvdEntries: 0, nvdWithFixes: 0, kernelFiles: 0, kernelWithFixes: 0, noDate: 0 };

for (const f of readdirSync(dataDir).filter((n) => /^nvd-\d{4}\.json\.gz$/.test(n)).sort()) {
  for await (const t of feedItems(createReadStream(join(dataDir, f)).pipe(createGunzip()))) {
    const cve = JSON.parse(t).cve;
    stats.nvdEntries++;
    dates.set(cve.id, { published: cve.published, modified: cve.lastModified });
    if (cve.vulnStatus === 'Rejected' || patchFixesOf(cve.references).length === 0) continue;
    const a = adv(parseNvd({ cve }).records, 'nvd');
    if (!a) continue;
    const r = fixRefRows(a);
    if (r.length) stats.nvdWithFixes++;
    rows.push(...r);
  }
}
const kroot = join(dataDir, 'kvulns/cve/published');
for (const y of readdirSync(kroot)) {
  for (const f of readdirSync(join(kroot, y)).filter((n) => n.endsWith('.json'))) {
    stats.kernelFiles++;
    const rec = JSON.parse(readFileSync(join(kroot, y, f), 'utf8'));
    const d = dates.get(rec.cveMetadata.cveId);
    if (!d) {
      stats.noDate++;
      continue;
    }
    rec.cveMetadata.datePublished ??= d.published;
    rec.cveMetadata.dateUpdated ??= d.modified;
    const a = adv(parseCveRecord(rec).records, 'cve-list');
    if (!a) continue;
    const r = fixRefRows(a);
    if (r.length) stats.kernelWithFixes++;
    rows.push(...r);
  }
}
// Advisory rows from the staging dump's evidence, so origins are decided as the loader would.
const dump = JSON.parse(readFileSync(dumpPath, 'utf8'))[0].results as Record<string, string>[];
const byVuln = new Map<string, FixRefRow[]>();
for (const r of rows) byVuln.set(r.vuln_key, [...(byVuln.get(r.vuln_key) ?? []), r]);
for (const d of dump) {
  if (!byVuln.has(d.vuln_key)) continue;
  for (const e of JSON.parse(d.evidence) as { source: string; sourceId: string; kind: FixRefRow['kind'] }[]) {
    byVuln.get(d.vuln_key)?.push({
      source: e.source,
      source_id: e.sourceId,
      repo: d.repo,
      ref: d.ref,
      vuln_key: d.vuln_key,
      kind: e.kind,
      ecosystem: (JSON.parse(d.ecosystems) as string[])[0] ?? null,
      published: d.published,
      record_modified: d.published ?? '2026-01-01T00:00:00.000Z',
    } as FixRefRow);
  }
}
const out: string[] = [];
const split: Record<string, number> = {};
for (const [v, refs] of byVuln) {
  for (const u of deriveFixCommits(v, refs, [], '2026-12-17T00:00:00.000Z').upserts) {
    const k = `${u.origin}/${u.confidence}`;
    split[k] = (split[k] ?? 0) + 1;
    if (u.origin === 'advisory') continue;
    out.push(JSON.stringify(u));
  }
}
writeFileSync(outPath, `${out.join('\n')}\n`);
console.log(JSON.stringify({ stats, fixRefRows: rows.length, split, written: out.length }));
