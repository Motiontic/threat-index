"""Draw the blind hand-check samples of the fix-commit tiers (staging, 18 Dec 2026, after fill day 4).

Population: every staging `fix_commits` row of the tier (`grade = 'gold'` or `'silver'`), read at 12:05 UTC with
`SELECT vuln_key, repo, ref, sha, pr, url, origin, confidence, grade, own_record, reachable FROM fix_commits
WHERE grade = '<tier>'`. Simple random sample, n = 100 a tier, seeds recorded, over the population sorted by
(vuln_key, repo, ref). Usage: python3 draw.py <pop-gold.json> <pop-silver.json> <out-dir>
"""
import collections, hashlib, json, random, sys

N = 100
SEEDS = {'gold': 2026121801, 'silver': 2026121802}


def load(path):
    d = json.load(open(path))
    return d[0]['results']


def draw(tier, rows, out):
    pop = sorted(rows, key=lambda r: (r['vuln_key'], r['repo'], r['ref']))
    h = hashlib.sha256(json.dumps([(r['vuln_key'], r['repo'], r['ref']) for r in pop]).encode()).hexdigest()
    sample = random.Random(SEEDS[tier]).sample(pop, N)
    doc = {
        'tier': tier,
        'seed': SEEDS[tier],
        'n': N,
        'method': 'random.Random(seed).sample over the tier sorted by (vuln_key, repo, ref)',
        'population': len(pop),
        'population_sha256': h,
        'population_by_origin': dict(collections.Counter(r['origin'] for r in pop)),
        'sample_by_origin': dict(collections.Counter(r['origin'] for r in sample)),
        'sample': [dict(idx=i, **{k: r[k] for k in ('vuln_key', 'repo', 'ref', 'sha', 'pr', 'url', 'origin', 'confidence', 'own_record', 'reachable')})
                   for i, r in enumerate(sample)],
    }
    json.dump(doc, open(f'{out}/sample-{tier}.json', 'w'), indent=1)
    print(tier, len(pop), doc['population_by_origin'], doc['sample_by_origin'])


if __name__ == '__main__':
    gold, silver, out = sys.argv[1:4]
    draw('gold', load(gold), out)
    draw('silver', load(silver), out)
