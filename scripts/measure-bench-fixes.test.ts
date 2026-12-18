/**
 * How many of the agentic bench's bugs MTI holds the bench's exact fix commit for, before and after the
 * `github-repo-advisories` source, with the real parser, `fixRefRows` and `deriveFixCommits`. Skipped unless
 * BENCH_DIR is set, to a folder holding:
 *
 *   new-candidates.jsonl   agentic-bench/fixit/new-candidates.jsonl (repo, fix_commit, cves, advisories)
 *   repoadv/<owner>__<repo>.json   GET /repos/{repo}/security-advisories?state=published, every page, per watched repo
 *   prmerges.json          { ghsa: [{ pr, sha }] }: GET /repos/{repo}/pulls/{n} merge commits, read as the pattern reads them
 *   st/bench-adv.json      staging: SELECT source, source_id, vuln_key FROM advisories WHERE source_id IN (<bench ids>)
 *   st/bench-fixrefs.json  staging: SELECT … FROM fix_refs WHERE vuln_key IN (<their keys>)
 *
 *   BENCH_DIR=… npx vitest run scripts/measure-bench-fixes.test.ts
 *
 * Prints JSON to stderr: per bench bug, whether a fix_commits row with the exact commit exists (staging's fix_refs
 * alone, then with the repository advisories' rows), and its confidence and own_record.
 */
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { it } from 'vitest';
import { deriveFixCommits, type FixRefRow } from '../packages/core/src/fix-commits.ts';
import type { AdvisoryRecord } from '../packages/core/src/types.ts';
import { fixRefRows } from '../packages/linker/src/fixes.ts';
import { parse } from '../packages/parsers/src/github-repo-advisory.ts';

const dir = process.env.BENCH_DIR;
const read = (f: string) => JSON.parse(readFileSync(join(dir as string, f), 'utf8'));
const rows = (f: string) => (read(f) as [{ results: Record<string, unknown>[] }])[0].results;

interface Bug {
  repo: string;
  fix_commit: string;
  cves: string[];
  advisories: string[];
}

it.skipIf(!dir)('measures exact fix commits for the bench bugs', () => {
  const bugs = readFileSync(join(dir as string, 'new-candidates.jsonl'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Bug);
  const keyOf = new Map<string, string>();
  for (const r of rows('st/bench-adv.json'))
    if (typeof r.vuln_key === 'string') keyOf.set(String(r.source_id), r.vuln_key);
  const staging = rows('st/bench-fixrefs.json') as unknown as FixRefRow[];
  const prMerges = read('prmerges.json') as Record<string, Array<{ pr: number; sha: string }>>;

  const repoRefs: FixRefRow[] = [];
  const repoKey = new Map<string, string>();
  let advisories = 0;
  for (const f of readdirSync(join(dir as string, 'repoadv'))) {
    const repo = f.replace(/\.json$/, '').replace('__', '/');
    for (const a of read(join('repoadv', f)) as Array<{ ghsa_id: string }>) {
      const out = parse({ repo, advisory: a, prMerges: prMerges[a.ghsa_id] });
      const adv = out.records.find((r) => 'sourceId' in r) as AdvisoryRecord;
      advisories++;
      repoKey.set(adv.sourceId, adv.vulnKey ?? adv.sourceId);
      repoRefs.push(...fixRefRows(adv));
    }
  }

  const now = '2026-12-18T12:00:00.000Z';
  const exact = (refs: FixRefRow[], keys: Set<string>, bug: Bug) => {
    for (const k of keys) {
      const plan = deriveFixCommits(k, refs, [], now);
      const hit = plan.upserts.find(
        (r) => r.repo === bug.repo.toLowerCase() && r.sha === bug.fix_commit.toLowerCase(),
      );
      if (hit) return { key: k, confidence: hit.confidence, own_record: hit.own_record, grade: hit.grade };
    }
    return null;
  };
  const per = bugs.map((bug) => {
    const ids = [...bug.cves, ...bug.advisories];
    const keys = new Set(ids.map((i) => keyOf.get(i) ?? repoKey.get(i) ?? i));
    const before = exact(staging, keys, bug);
    const after = exact([...staging, ...repoRefs], keys, bug);
    return {
      repo: bug.repo,
      fix: bug.fix_commit,
      ghsaOnly: !bug.cves.some((c) => c.startsWith('CVE-')),
      before,
      after,
    };
  });
  const count = (f: (p: (typeof per)[number]) => boolean) => per.filter(f).length;
  const summary = {
    bugs: per.length,
    repoAdvisories: advisories,
    repoFixRefs: repoRefs.length,
    exactBefore: count((p) => p.before !== null),
    exactAfter: count((p) => p.after !== null),
    exactAfterOwnRecord: count((p) => p.after?.own_record === 1),
    exactAfterByConfidence: {
      high: count((p) => p.after?.confidence === 'high'),
      medium: count((p) => p.after?.confidence === 'medium'),
      low: count((p) => p.after?.confidence === 'low'),
    },
    ghsaOnlyExactAfter: count((p) => p.ghsaOnly && p.after !== null),
  };
  if (process.env.BENCH_OUT) writeFileSync(process.env.BENCH_OUT, JSON.stringify(per, null, 1));
  process.stderr.write(`\n${JSON.stringify(summary, null, 1)}\n`);
});
