import json, subprocess, sys, time, re
d = json.load(open(sys.argv[1]))['advisories']; out = sys.argv[2]
def gh(path):
    time.sleep(0.4)
    p = subprocess.run(['gh', 'api', path], capture_output=True, text=True)
    return json.loads(p.stdout) if p.returncode == 0 else {'_error': p.stderr.strip()[:300]}
adv, prs = {}, {}
for x in d:
    k = f"{x['repo']} {x['ghsa']}"
    adv[k] = gh(f"repos/{x['repo']}/security-advisories/{x['ghsa']}")
    text = adv[k].get('description') or ''
    nums = set(int(n) for n in re.findall(r'#(\d{1,9})\b', text)) | set(int(n) for n in re.findall(r'/pull/(\d{1,9})', text))
    for n in sorted(nums):
        pk = f"{x['repo']}#{n}"
        if pk in prs: continue
        p = gh(f"repos/{x['repo']}/pulls/{n}")
        prs[pk] = {f: p.get(f) for f in ('_error', 'number', 'merged_at', 'merge_commit_sha', 'title')}
json.dump(adv, open(f'{out}/advisories.json', 'w')); json.dump(prs, open(f'{out}/prs.json', 'w'))
print(len(adv), sum('_error' in v for v in adv.values()), len(prs))
