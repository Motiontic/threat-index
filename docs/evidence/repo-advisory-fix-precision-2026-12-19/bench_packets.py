import os
import json, random, subprocess, time, hashlib, os
D = os.environ['DATA']
b = json.load(open('docs/evidence/staging-2026-12-19-repo-advisories/bench/bench-ghsa-only.json')); adv = json.load(open(f'{D}/bench/advisories.json'))
def load(v):
    by = {}
    for r in json.load(open(f'{D}/bench/rows-{v}.json')): by.setdefault(r['advisory'].split(' ')[1].upper(), []).append(r)
    return by
o, n = load('main'), load('new')
ok = lambda by, x: any(r['sha'] == x['fix'] and r['confidence'] in ('medium', 'high') for g in x['ids'] for r in by.get(g.upper(), []))
lost = [x for x in b if ok(o, x) and not ok(n, x)]
random.Random(2026121905).shuffle(lost)
def gh(path):
    time.sleep(0.4); p = subprocess.run(['gh', 'api', path], capture_output=True, text=True)
    return json.loads(p.stdout) if p.returncode == 0 else {'_error': p.stderr.strip()[:300]}
os.makedirs(f'{D}/bpackets', exist_ok=True); key = []; hashes = []
for i, x in enumerate(lost):
    rid = f'b{i}'; k = [k for k in adv if k.endswith(' ' + x['ids'][0])][0]; a = adv[k]
    repo = x['repo'].replace('https://github.com/', ''); c = gh(f"repos/{repo}/commits/{x['fix']}")
    lines = [f'# Packet {rid}', '', '## Advisory', f"id: {a.get('ghsa_id')}", f"CVE: {a.get('cve_id') or 'none'}",
             f"severity: {a.get('severity')}", f"summary: {a.get('summary')}", '', 'description:', (a.get('description') or '')[:8000], '',
             '## Commit', f'repo: {repo}', f"sha: {x['fix']}"]
    if '_error' in c: lines += ['', '(the commit could not be fetched)']
    else:
        lines += ['', 'message:', c['commit']['message'], '', 'files:'] + [f"  {f['filename']} +{f.get('additions',0)} -{f.get('deletions',0)}" for f in c.get('files', [])]
        diff = ''.join(f"--- {f['filename']}\n{f.get('patch','(no patch shown)')}\n" for f in c.get('files', []))
        lines += ['', 'diff (capped at 14,000 characters):', diff[:14000]]
    t = '\n'.join(lines); open(f'{D}/bpackets/{rid}.md', 'w').write(t); hashes.append(f'{hashlib.sha256(t.encode()).hexdigest()}  {rid}.md')
    key.append({'row': rid, 'ids': x['ids'], 'repo': x['repo'], 'fix': x['fix'], 'fetch_error': '_error' in c})
json.dump({'shuffle_seed': 2026121905, 'rows': key}, open(f'{D}/bpackets-key.json', 'w'), indent=1)
open(f'{D}/bpackets.sha256', 'w').write('\n'.join(hashes) + '\n'); print(len(key), sum(k['fetch_error'] for k in key))
