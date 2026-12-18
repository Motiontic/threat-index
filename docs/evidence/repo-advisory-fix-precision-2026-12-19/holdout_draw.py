# Holdout frame: github-repo-advisories advisories on staging with at least one fix_refs row, minus the 95 advisories
# of the #105 sample. Draw 120 advisories with seed 2026121902 (sorted by GHSA id first).
import json, random, re, sys
refs = json.load(open(sys.argv[1])); advs = json.load(open(sys.argv[2])); sample = json.load(open(sys.argv[3]))['sample']
used = {r['evidence'][0]['sourceId'] for r in sample}
url = {a['source_id']: a['url'] for a in advs}
frame = sorted({r['source_id'] for r in refs} - used)
pick = random.Random(2026121902).sample(frame, 120)
out = []
for g in sorted(pick):
    if g in url:
        repo = re.match(r'https://github\.com/([^/]+/[^/]+)/security/advisories/', url[g]).group(1)
    else:  # fix_refs but no D1 advisories row (kept cold): the own repo of its PR or merge-commit refs
        rr = sorted((r for r in refs if r['source_id'] == g), key=lambda r: (r['repo'], r['ref']))
        own = [r['repo'] for r in rr if r['kind'] in ('pr', 'ref_other')] or [r['repo'] for r in rr]
        repo = own[0].replace('https://github.com/', '')
    out.append({'ghsa': g, 'repo': repo})
json.dump({'seed': 2026121902, 'frame': len(frame), 'n': len(out), 'advisories': out}, open(sys.argv[4], 'w'), indent=1)
print(len(frame), len(out))
