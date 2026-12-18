/**
 * How many of the agentic bench's bugs MTI holds the bench's exact fix commit for, before and after the
 * `github-repo-advisories` source, with the real parser, `fixRefRows` and `deriveFixCommits`, and whether each hit
 * passes `own_record` and is reachable. Skipped unless BENCH_DIR is set, to a folder holding:
 *
 *   new-candidates.jsonl   the bench's gold set: Motiontic/agentic-bench `fixit/new-candidates.jsonl` (198 bugs: repo,
 *                          fix_commit, cves, advisories; measured at 3633fc2)
 *   repoadv/<owner>__<repo>.json   GET /repos/{repo}/security-advisories?state=published&per_page=100, every page,
 *                          for each repo of packages/sources/src/watchlists/agent-tools.ts
 *   prmerges.json          { ghsa: [{ pr, sha }] }: GET /repos/{repo}/pulls/{n} for each own-repo PR ref the pattern
 *                          would read (repo-advisories.ts prsToRead), kept when merged, with merge_commit_sha
 *   st/bench-adv.json      staging, `wrangler d1 execute ti_advisories_staging --remote --json`:
 *                          SELECT source, source_id, vuln_key FROM advisories WHERE source_id IN (<bench ids>)
 *   st/bench-fixrefs.json  staging, same database: SELECT source, source_id, repo, ref, vuln_key, kind, ecosystem,
 *                          published, record_modified, cves FROM fix_refs
 *                          WHERE vuln_key IN (<vuln_keys of bench-adv>) OR vuln_key IN (<bench ids>)
 *
 * (<bench ids> is every id in the bugs' `cves` and `advisories`.)
 *
 * Reachability, as fix-reach checks it (apps/collector/src/fix-reach.ts): GET /repos/{o}/{r}/compare/HEAD...{sha};
 * `behind` or `identical` is reachable (1), `ahead` or `diverged` is not (0), anything else unknown (null). Answers
 * are kept in BENCH_DIR/reach.json; a commit missing from it is asked only when GITHUB_TOKEN is set.
 *
 *   BENCH_DIR=… [GITHUB_TOKEN=…] [BENCH_OUT=per-bug.json] npx vitest run scripts/measure-bench-fixes.test.ts
 *
 * Prints the summary as JSON to stderr; BENCH_OUT gets one entry per bug.
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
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

type Reach = 'behind' | 'identical' | 'ahead' | 'diverged' | 'unknown';
const REACHABLE: Record<Reach, 0 | 1 | null> = {
  behind: 1,
  identical: 1,
  ahead: 0,
  diverged: 0,
  unknown: null,
};

/** compare/HEAD...sha status for each `repo@sha`, from BENCH_DIR/reach.json, asking GitHub for missing ones. */
async function reachOf(wanted: { repo: string; sha: string }[]): Promise<Map<string, Reach>> {
  const file = join(dir as string, 'reach.json');
  const cache = new Map<string, Reach>(
    existsSync(file) ? Object.entries(JSON.parse(readFileSync(file, 'utf8')) as Record<string, Reach>) : [],
  );
  const token = process.env.GITHUB_TOKEN;
  for (const { repo, sha } of wanted) {
    const k = `${repo}@${sha}`;
    if (cache.has(k) || !token) continue;
    const slug = repo.replace(/^https:\/\/github\.com\//, '');
    const res = await fetch(`https://api.github.com/repos/${slug}/compare/HEAD...${sha}?per_page=1`, {
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/vnd.github+json',
        'user-agent': 'ti-measure',
      },
    });
    const status = res.ok ? ((await res.json()) as { status?: string }).status : undefined;
    cache.set(k, status && status in REACHABLE ? (status as Reach) : 'unknown');
  }
  writeFileSync(file, JSON.stringify(Object.fromEntries(cache), null, 1));
  return cache;
}

it.skipIf(!dir)('measures exact fix commits for the bench bugs', { timeout: 600_000 }, async () => {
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
  const hits = per.flatMap((p) =>
    p.before || p.after ? [{ repo: p.repo.toLowerCase(), sha: p.fix.toLowerCase() }] : [],
  );
  const reach = await reachOf(hits);
  const reachable = (p: (typeof per)[number]) => {
    const r = reach.get(`${p.repo.toLowerCase()}@${p.fix.toLowerCase()}`);
    return r === undefined ? undefined : REACHABLE[r];
  };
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
    reachChecked: count((p) => (p.before !== null || p.after !== null) && reachable(p) !== undefined),
    reachOfExactAfter: Object.fromEntries(
      (['behind', 'identical', 'ahead', 'diverged', 'unknown'] as Reach[]).map((r) => [
        r,
        count((p) => p.after !== null && reach.get(`${p.repo.toLowerCase()}@${p.fix.toLowerCase()}`) === r),
      ]),
    ),
    exactOwnReachableBefore: count((p) => p.before?.own_record === 1 && reachable(p) === 1),
    exactOwnReachableAfter: count((p) => p.after?.own_record === 1 && reachable(p) === 1),
  };
  if (process.env.BENCH_OUT)
    writeFileSync(
      process.env.BENCH_OUT,
      JSON.stringify(
        per.map((p) => ({ ...p, reachable: reachable(p) ?? null })),
        null,
        1,
      ),
    );
  process.stderr.write(`\n${JSON.stringify(summary, null, 1)}\n`);
});
