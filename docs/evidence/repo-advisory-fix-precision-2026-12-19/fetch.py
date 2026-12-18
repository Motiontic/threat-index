# Read-only GitHub fetch for the re-run: each sampled advisory, and every own-repo PR its text names.
import json, subprocess, sys, time, re, os
out = sys.argv[2]
s = json.load(open(sys.argv[1]))['sample']
def gh(path):
    time.sleep(0.4)
    p = subprocess.run(['gh', 'api', path], capture_output=True, text=True)
    if p.returncode != 0:
        return {'_error': p.stderr.strip()[:300]}
    return json.loads(p.stdout)
adv = {}
for r in s:
    ghsa = r['evidence'][0]['sourceId']; repo = r['repo'].split('github.com/')[1]
    k = f'{repo} {ghsa}'
    if k in adv: continue
    adv[k] = gh(f'repos/{repo}/security-advisories/{ghsa}')
    print('adv', k, '_error' in adv[k], flush=True)
json.dump(adv, open(f'{out}/advisories.json', 'w'))
prs = {}
for k, a in adv.items():
    repo = k.split(' ')[0]
    text = a.get('description') or ''
    nums = set(int(n) for n in re.findall(r'#(\d{1,9})\b', text)) | set(int(n) for n in re.findall(r'/pull/(\d{1,9})', text))
    for n in sorted(nums):
        pk = f'{repo}#{n}'
        if pk in prs: continue
        d = gh(f'repos/{repo}/pulls/{n}')
        prs[pk] = {x: d.get(x) for x in ('_error', 'number', 'merged_at', 'merge_commit_sha', 'created_at', 'title')} | {'base': (d.get('base') or {}).get('repo', {}).get('full_name')}
    print('prs', k, len(nums), flush=True)
json.dump(prs, open(f'{out}/prs.json', 'w'))
