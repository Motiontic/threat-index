// Re-run of the #105 sample (seed 2026121901) under one version of the link rules. Read-only: no network, no D1.
// Bundled with esbuild from a checkout (see README "Reproduce"), so it runs that checkout's own pattern, parser,
// linker and derive. Inputs (args): sample.json, the folder holding advisories.json and prs.json (GitHub answers,
// not committed: third-party text), and an output path.
// For each advisory of the sample it computes what the pattern would read (prsToRead on the new code; the old
// pattern's ownRepoPrs order on the old code), the parser's fixes, the linker's fix_refs rows and the derive's
// fix_commits rows, and writes every commit row with its confidence.
import { readFileSync, writeFileSync } from 'node:fs';
import { deriveFixCommits } from '../../../packages/core/src/fix-commits';
import { fixRefRows } from '../../../packages/linker/src/fixes';
import { parseRepoAdvisory } from '../../../packages/parsers/src/github-repo-advisory';
import * as pattern from '../../../packages/patterns/src/repo-advisories';
import * as text from '../../../packages/core/src/advisory-text';

const [samplePath, dataDir, outPath] = process.argv.slice(2) as [string, string, string];
const sample = JSON.parse(readFileSync(samplePath, 'utf8')).sample as any[];
const adv = JSON.parse(readFileSync(`${dataDir}/advisories.json`, 'utf8'));
const prs = JSON.parse(readFileSync(`${dataDir}/prs.json`, 'utf8'));

function toRead(repo: string, a: any): number[] {
  const p = pattern as any;
  if (typeof p.prsToRead === 'function') return p.prsToRead(repo, a);
  // The pattern of `main` before this change (prsToRead not exported): the same code, inlined.
  const t = typeof a.description === 'string' ? a.description : '';
  if (text.namesOwnCommit(text.textUrls(t), repo)) return [];
  return text.ownRepoPrs(t, repo).slice(0, pattern.PRS_PER_ADVISORY);
}

const rows: any[] = [];
const done = new Set<string>();
for (const s of sample) {
  const ghsa = s.evidence[0].sourceId;
  const repo = s.repo.replace('https://github.com/', '');
  const k = `${repo} ${ghsa}`;
  if (done.has(k)) continue;
  done.add(k);
  const a = adv[k];
  const prMerges = toRead(repo, a).flatMap((n) => {
    const p = prs[`${repo}#${n}`];
    if (!p?.merged_at || !p.merge_commit_sha) return [];
    return [{ pr: n, sha: p.merge_commit_sha, merged_at: p.merged_at }];
  });
  const out = parseRepoAdvisory({ repo, advisory: a, prMerges });
  const rec = out.records.find((r: any) => 'sourceId' in r) as any;
  const refs = fixRefRows(rec);
  const key = refs[0]?.vuln_key ?? s.vuln_key;
  const plan = deriveFixCommits(key, refs, [], 'NOW');
  for (const r of plan.upserts)
    if (r.sha) rows.push({ advisory: k, vuln_key: r.vuln_key, repo: r.repo, sha: r.sha, confidence: r.confidence, kinds: JSON.parse(r.evidence).map((e: any) => e.kind) });
}
writeFileSync(outPath, JSON.stringify(rows, null, 1));
console.log(done.size, 'advisories', rows.length, 'commit rows');
