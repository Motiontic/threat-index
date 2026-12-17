"""Draw the gold sample (fix-sources-cve, owner decision 2026-12-17).
Gold = cna_git commits (cve-rows.jsonl, the CVE-origin rows the new code derives) + advisory high commits from the
staging dump that do not rest on OSS-Fuzz bisection alone. 40-hex SHAs only. Simple random sample, seed recorded."""
import json, random, re, sys, hashlib, collections
S = sys.argv[1]; N = 60; SEED = 20261217
FULL = re.compile(r'^[0-9a-f]{40}$'); FUZZ = re.compile(r'^OSV-\d{4}-\d+$')
d = json.load(open(f'{S}/fix_commits-dump.json'))
rows = d if isinstance(d, list) else d.get('results', d)
if isinstance(rows, list) and rows and 'results' in rows[0]: rows = rows[0]['results']
adv = {}
stats = collections.Counter()
for r in rows:
    if r['confidence'] != 'high': continue
    stats['adv_high'] += 1
    if not r['sha'] or not FULL.match(r['sha']): stats['adv_high_not_40hex_or_pr'] += 1; continue
    ev = json.loads(r['evidence'])
    if ev and all(e['source'] == 'osv' and FUZZ.match(e['sourceId']) for e in ev) and any(e['kind'] == 'git_range' for e in ev):
        stats['adv_high_bisected'] += 1; continue
    adv[(r['vuln_key'], r['repo'].removesuffix('.git'), r['ref'])] = dict(r, origin='advisory', stratum='advisory_high')
cna = {}
for l in open(f'{S}/cve-rows.jsonl'):
    r = json.loads(l)
    if r['origin'] != 'cna_git': continue
    stats['cna_git'] += 1
    if not r['sha'] or not FULL.match(r['sha']): stats['cna_not_40hex'] += 1; continue
    k = (r['vuln_key'], r['repo'].removesuffix('.git'), r['ref'])
    if k in adv: stats['cna_also_advisory'] += 1; continue
    cna[k] = dict(r, stratum='cna_git')
pop = sorted(list(adv.values()) + list(cna.values()), key=lambda r: (r['vuln_key'], r['repo'], r['ref']))
stats['gold_advisory'] = len(adv); stats['gold_cna_git'] = len(cna); stats['gold_total'] = len(pop)
rng = random.Random(SEED)
sample = rng.sample(pop, N)
out = [{'idx': i, 'vuln_key': r['vuln_key'], 'repo': r['repo'], 'sha': r['sha'], 'url': r['url'], 'origin': r.get('origin','advisory'),
        'stratum': r['stratum'], 'evidence': json.loads(r['evidence'])} for i, r in enumerate(sample)]
h = hashlib.sha256(json.dumps([(r['vuln_key'], r['repo'], r['ref']) for r in pop]).encode()).hexdigest()
json.dump({'seed': SEED, 'n': N, 'method': 'random.Random(seed).sample over the gold population sorted by (vuln_key, repo, ref)',
           'population_sha256': h, 'stats': stats, 'sample': out}, open(f'{S}/gold/sample-gold.json', 'w'), indent=1)
print(dict(stats)); print(collections.Counter(r['stratum'] for r in out))
