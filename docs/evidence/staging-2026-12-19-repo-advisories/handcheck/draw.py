"""Draw the blind hand-check sample of the fix commits that #99's GitHub paths add (staging, 18 Dec 2026, evening).

Staging stores none of these rows yet: the collector's in-Worker step writes `fix_refs` but never derives
`fix_commits` (README §2). So the population is what the loader would store, computed read-only:

1. `SELECT * FROM fix_refs WHERE vuln_key IN (SELECT DISTINCT vuln_key FROM fix_refs WHERE source =
   'github-repo-advisories')` and `SELECT * FROM fix_commits WHERE vuln_key IN (<same>)`, from
   `ti_advisories_staging` with `wrangler d1 execute --remote` (SELECTs only).
2. `deriveFixCommits` from `packages/core/src/fix-commits.ts` at `main` `3f8ef43`, run per key over those rows
   (`derive.mts`), exactly as `apps/loader/src/fix-commits.ts` calls it.
3. Kept: commit rows (sha set) that it would upsert, that name `github-repo-advisories` in their evidence, and that
   are not stored now. That is every new commit row the advisory-text links (`ref_web`) and merged own-repo PRs
   (`ref_other`) add. None is gold or silver (README §3), so the draw has one stratum.

Simple random sample, n = 100, seed recorded, over the population sorted by (vuln_key, repo, ref).
Usage: python3 draw.py <pop-new-commits.json> <out-dir>
"""
import collections, hashlib, json, random, sys

N = 100
SEED = 2026121901


def kinds(r):
    return '+'.join(sorted({e['kind'] for e in r['evidence'] if e['source'] == 'github-repo-advisories'}))


def main(path, out):
    rows = json.load(open(path))
    pop = sorted(rows, key=lambda r: (r['vuln_key'], r['repo'], r['ref']))
    h = hashlib.sha256(json.dumps([(r['vuln_key'], r['repo'], r['ref']) for r in pop]).encode()).hexdigest()
    sample = random.Random(SEED).sample(pop, N)
    doc = {
        'stratum': 'ungraded (no gold or silver row exists in the population)',
        'seed': SEED,
        'n': N,
        'method': 'random.Random(seed).sample over the population sorted by (vuln_key, repo, ref)',
        'population': len(pop),
        'population_sha256': h,
        'population_by_confidence': dict(collections.Counter(r['confidence'] for r in pop)),
        'population_by_kind': dict(collections.Counter(kinds(r) for r in pop)),
        'sample_by_confidence': dict(collections.Counter(r['confidence'] for r in sample)),
        'sample_by_kind': dict(collections.Counter(kinds(r) for r in sample)),
        'sample': [dict(idx=i, kind=kinds(r), **{k: r[k] for k in ('vuln_key', 'repo', 'ref', 'sha', 'url', 'origin', 'confidence', 'grade', 'own_record')},
                        evidence=r['evidence'])
                   for i, r in enumerate(sample)],
    }
    json.dump(doc, open(f'{out}/sample.json', 'w'), indent=1)
    print(len(pop), doc['population_by_confidence'], doc['population_by_kind'], doc['sample_by_confidence'], doc['sample_by_kind'])


if __name__ == '__main__':
    main(*sys.argv[1:3])
