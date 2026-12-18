// Read-only: what the loader's deriveFixCommits would write for every key with a github-repo-advisories ref.
// Inputs in the working folder (wrangler --json output): refs.json (fix_refs of those keys), stored.json (fix_commits
// of those keys). Writes derived.json (every upsert naming github-repo-advisories) and pop-new-commits.json (the
// hand-check population: commit rows not stored now). Usage: node --experimental-strip-types derive.mts <path to
// packages/core/src/fix-commits.ts>
import { readFileSync, writeFileSync } from 'node:fs';
const fc = await import(process.argv[2]);
const refs = JSON.parse(readFileSync('refs.json', 'utf8'))[0].results;
const stored = JSON.parse(readFileSync('stored.json', 'utf8'))[0].results;
const keys = [...new Set(refs.filter((r: any) => r.source === 'github-repo-advisories').map((r: any) => r.vuln_key))].sort() as string[];
const storedKeys = new Set(stored.map((s: any) => `${s.vuln_key} ${s.repo} ${s.ref}`));
const out: any[] = [];
for (const k of keys) {
  const plan = fc.deriveFixCommits(k, refs.filter((r: any) => r.vuln_key === k), stored.filter((s: any) => s.vuln_key === k), 'NOW');
  for (const row of plan.upserts) {
    if (!JSON.parse(row.evidence).some((e: any) => e.source === 'github-repo-advisories')) continue;
    out.push(row);
  }
}
writeFileSync('derived.json', JSON.stringify(out));
const pop = out
  .filter((r) => r.sha !== null && !storedKeys.has(`${r.vuln_key} ${r.repo} ${r.ref}`))
  .map((r) => ({ vuln_key: r.vuln_key, repo: r.repo, ref: r.ref, sha: r.sha, pr: r.pr, url: r.url, origin: r.origin, confidence: r.confidence, grade: r.grade, own_record: r.own_record ? 1 : 0, evidence: JSON.parse(r.evidence) }));
writeFileSync('pop-new-commits.json', JSON.stringify(pop));
console.log(keys.length, out.length, pop.length);
