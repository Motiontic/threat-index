"""Advisory-gold sample (fix-sources-cve, 2026-12-17 follow-up): advisory `high` commits from the staging dump that do
not rest on OSS-Fuzz bisection alone, 40-hex SHAs only (same rule as draw_gold.py). Rows already judged in the first
gold sample are left out. Simple random sample, n=60, seed recorded."""
import json, random, re, sys, hashlib
S = sys.argv[1]; N = 60; SEED = 20261218
FULL = re.compile(r'^[0-9a-f]{40}$'); FUZZ = re.compile(r'^OSV-\d{4}-\d+$')
d = json.load(open(f'{S}/fix_commits-dump.json'))
rows = d if isinstance(d, list) else d.get('results', d)
if isinstance(rows, list) and rows and 'results' in rows[0]: rows = rows[0]['results']
first = {(r['vuln_key'], r['repo'], r['sha']) for r in json.load(open(f'{S}/gold/sample-gold.json'))['sample']}
pop = []
for r in rows:
    if r['confidence'] != 'high' or not r['sha'] or not FULL.match(r['sha']): continue
    ev = json.loads(r['evidence'])
    if ev and all(e['source'] == 'osv' and FUZZ.match(e['sourceId']) for e in ev) and any(e['kind'] == 'git_range' for e in ev): continue
    pop.append(r)
pop.sort(key=lambda r: (r['vuln_key'], r['repo'], r['ref']))
n_pop = len(pop)
cand = [r for r in pop if (r['vuln_key'], r['repo'], r['sha']) not in first]
sample = random.Random(SEED).sample(cand, N)
out = [{'idx': i, 'vuln_key': r['vuln_key'], 'repo': r['repo'], 'sha': r['sha'], 'url': r['url'], 'evidence': json.loads(r['evidence'])} for i, r in enumerate(sample)]
h = hashlib.sha256(json.dumps([(r['vuln_key'], r['repo'], r['ref']) for r in pop]).encode()).hexdigest()
json.dump({'seed': SEED, 'n': N, 'population': n_pop, 'excluded_already_judged': n_pop - len(cand),
           'method': 'random.Random(seed).sample over advisory gold sorted by (vuln_key, repo, ref), minus rows of sample-gold.json',
           'population_sha256': h, 'sample': out}, open(f'{S}/advgold/sample-advgold.json', 'w'), indent=1)
import collections
print(n_pop, len(cand)); print(collections.Counter(r['repo'].split('/')[2] for r in out)); print(collections.Counter(r['vuln_key'].split('-')[0] for r in out))
