// Read-only gap measure (README §1). Inputs (wrangler --json): allrefs.json = SELECT * FROM fix_refs WHERE vuln_key IN
// (SELECT DISTINCT r.vuln_key FROM fix_refs r LEFT JOIN fix_commits fc ON fc.vuln_key = r.vuln_key AND fc.repo = r.repo
// AND fc.ref = r.ref WHERE fc.vuln_key IS NULL); allstored.json = the same on fix_commits. Writes gap.json.
// Usage: node --experimental-strip-types gap.mts <path to packages/core/src/fix-commits.ts>
import { readFileSync, writeFileSync } from 'node:fs';
const fc = await import(process.argv[2]);
const refs = JSON.parse(readFileSync('allrefs.json','utf8'))[0].results;
const stored = JSON.parse(readFileSync('allstored.json','utf8'))[0].results;
const keys = [...new Set(refs.map((r:any)=>r.vuln_key))].sort() as string[];
const by = (a:any[]) => { const m = new Map<string,any[]>(); for (const x of a) { const l = m.get(x.vuln_key) ?? []; l.push(x); m.set(x.vuln_key,l);} return m; };
const R = by(refs), S = by(stored);
const res:any[] = [];
for (const k of keys) {
  const plan = fc.deriveFixCommits(k, R.get(k) ?? [], S.get(k) ?? [], 'NOW');
  const sk = new Set((S.get(k) ?? []).map((s:any)=>s.repo+' '+s.ref));
  for (const u of plan.upserts) res.push({ vuln_key:k, repo:u.repo, ref:u.ref, isNew: !sk.has(u.repo+' '+u.ref), sha: u.sha, grade:u.grade, confidence:u.confidence, origin:u.origin, sources:[...new Set(JSON.parse(u.evidence).map((e:any)=>e.source))] });
  for (const d of plan.deletes) res.push({ vuln_key:k, repo:d.repo, ref:d.ref, del:true });
}
writeFileSync('gap.json', JSON.stringify(res));
console.log(keys.length, res.length);
