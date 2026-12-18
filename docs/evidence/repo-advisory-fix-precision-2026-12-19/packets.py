# Blind packets for the holdout and the 2 new sample rows. No grade, kind, confidence, group or how the link was found.
import os
import json, random, subprocess, time, hashlib, os, sys
D = os.environ['DATA']
n = json.load(open(f'{D}/holdout/rows-new.json')); o = json.load(open(f'{D}/holdout/rows-main.json'))
om = {(r['vuln_key'], r['repo'], r['sha']): r for r in o}; nm = {(r['vuln_key'], r['repo'], r['sha']): r for r in n}
kept = sorted([r for k, r in nm.items() if r['confidence'] != 'low'], key=lambda r: (r['vuln_key'], r['repo'], r['sha']))
dropped = sorted([r for k, r in om.items() if r['confidence'] != 'low' and nm.get(k, {}).get('confidence') in (None, 'low')], key=lambda r: (r['vuln_key'], r['repo'], r['sha']))
kept_s = random.Random(2026121903).sample(kept, 50)
s_new = json.load(open(f'{D}/rows-new.json')); s_old = json.load(open(f'{D}/rows-main.json'))
s_om = {(r['vuln_key'], r['repo'], r['sha']) for r in s_old}
added = [r for r in s_new if r['confidence'] != 'low' and (r['vuln_key'], r['repo'], r['sha']) not in s_om]
rows = [dict(r, group='holdout-kept') for r in kept_s] + [dict(r, group='holdout-dropped') for r in dropped] + [dict(r, group='sample-added') for r in added]
random.Random(2026121904).shuffle(rows)
advs = {**json.load(open(f'{D}/holdout/advisories.json')), **json.load(open(f'{D}/advisories.json'))}
def gh(path):
    time.sleep(0.4); p = subprocess.run(['gh', 'api', path], capture_output=True, text=True)
    return json.loads(p.stdout) if p.returncode == 0 else {'_error': p.stderr.strip()[:300]}
os.makedirs(f'{D}/packets', exist_ok=True)
key = []; hashes = []
for i, r in enumerate(rows):
    rid = f'h{i}'; a = advs[r['advisory']]; repo = r['repo'].replace('https://github.com/', '')
    c = gh(f"repos/{repo}/commits/{r['sha']}")
    desc = (a.get('description') or '')[:8000]
    lines = [f'# Packet {rid}', '', '## Advisory', f"id: {a.get('ghsa_id')}", f"CVE: {a.get('cve_id') or 'none'}",
             f"severity: {a.get('severity')}", f"summary: {a.get('summary')}", '', 'description:', desc, '',
             '## Commit', f'repo: {repo}', f"sha: {r['sha']}"]
    if '_error' in c:
        lines += ['', '(the commit could not be fetched)']
    else:
        lines += ['', 'message:', c['commit']['message'], '', 'files:']
        lines += [f"  {f['filename']} +{f.get('additions',0)} -{f.get('deletions',0)}" for f in c.get('files', [])]
        diff = ''.join(f"--- {f['filename']}\n{f.get('patch','(no patch shown)')}\n" for f in c.get('files', []))
        lines += ['', 'diff (capped at 14,000 characters):', diff[:14000]]
    text = '\n'.join(lines); open(f'{D}/packets/{rid}.md', 'w').write(text)
    hashes.append(f"{hashlib.sha256(text.encode()).hexdigest()}  {rid}.md")
    key.append({'row': rid, 'group': r['group'], 'advisory': r['advisory'], 'vuln_key': r['vuln_key'], 'repo': r['repo'], 'sha': r['sha'], 'new_confidence': nm.get((r['vuln_key'], r['repo'], r['sha']), {}).get('confidence') if r['group'] != 'sample-added' else r['confidence'], 'fetch_error': '_error' in c})
json.dump({'seeds': {'kept_draw': 2026121903, 'shuffle': 2026121904}, 'kept_population': len(kept), 'dropped_population': len(dropped), 'rows': key}, open(f'{D}/packets-key.json', 'w'), indent=1)
open(f'{D}/packets.sha256', 'w').write('\n'.join(hashes) + '\n')
print(len(rows), len(kept), len(dropped), len(added), sum(k['fetch_error'] for k in key))
