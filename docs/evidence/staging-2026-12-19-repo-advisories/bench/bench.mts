// Read-only bench check (README §6). Inputs (wrangler --json): bench_refs.json and bench_stored.json = every fix_refs /
// fix_commits row of the keys of the advisories rows whose source_id is a bench GHSA id. Writes bench_derived.json
// (stored rows plus what the derive would upsert), which is matched against the bench's fix_commit per bug.
// Usage: node --experimental-strip-types bench.mts <path to packages/core/src/fix-commits.ts>
import { readFileSync, writeFileSync } from 'node:fs';
const fc = await import(process.argv[2]);
const refs = JSON.parse(readFileSync('bench_refs.json','utf8'))[0].results;
const stored = JSON.parse(readFileSync('bench_stored.json','utf8'))[0].results;
const keys = [...new Set(refs.map((r:any)=>r.vuln_key))].sort() as string[];
const rows:any[] = [];
for (const k of keys) {
  const plan = fc.deriveFixCommits(k, refs.filter((r:any)=>r.vuln_key===k), stored.filter((s:any)=>s.vuln_key===k), 'NOW');
  const up = new Map(plan.upserts.map((u:any)=>[u.repo+' '+u.ref,u]));
  const del = new Set(plan.deletes.map((d:any)=>d.repo+' '+d.ref));
  for (const s of stored.filter((s:any)=>s.vuln_key===k)) if (!up.has(s.repo+' '+s.ref) && !del.has(s.repo+' '+s.ref)) up.set(s.repo+' '+s.ref, s);
  for (const u of up.values()) rows.push(u);
}
writeFileSync('bench_derived.json', JSON.stringify(rows));
console.log(keys.length, rows.length);
