# Why 58 of the bench's 120 GHSA-only bugs are not in staging (README §5). Read-only. Inputs: the #105 per-bug file,
# the watchlist (packages/sources/src/watchlists/agent-tools.ts as JSON), the source's staging cursor row, and each
# missing advisory as GitHub returns it (GET /repos/{repo}/security-advisories/{ghsa}).
import json, sys, collections
bench, watchlist, cursor, missing, out = sys.argv[1:6]
b = json.load(open(bench)); wl = [r.lower() for r in json.load(open(watchlist))]
cur = json.loads(json.load(open(cursor))[0]['value']); at = cur['at']; marks = cur['r']
adv = json.load(open(missing))
# The bench names siyuan-note/siyuan-harmony for one bug; GitHub publishes that advisory in siyuan-note/siyuan.
PUBLISHED_IN = {'GHSA-m6pq-4377-39fx': 'siyuan-note/siyuan'}
rows = []
for x in b:
    if x['in_staging']: continue
    g = x['ids'][0]; repo = PUBLISHED_IN.get(g, x['repo'].split('github.com/')[1]).lower()
    a = next(v for k, v in adv.items() if k.lower().endswith(g.lower()) and '_error' not in v)
    i = wl.index(repo) if repo in wl else None
    if i is None: why = 'repo not on the watchlist'
    elif i >= at: why = 'first pass has not reached the repo yet'
    elif a.get('cve_id'): why = 'loaded cold: CVE-keyed, and the CVE is not in staging vulns yet'
    else: why = 'other'
    rows.append({'ids': x['ids'], 'repo': repo, 'watchlist_index': i, 'cve_id': a.get('cve_id'), 'published_at': a.get('published_at'), 'why': why})
summary = {'watchlist': len(wl), 'cursor_at': at, 'missing': len(rows), 'by_reason': collections.Counter(r['why'] for r in rows),
           'not_reached_by_repo': collections.Counter(r['repo'] for r in rows if r['why'].startswith('first pass'))}
json.dump({'summary': summary, 'bugs': rows}, open(out, 'w'), indent=1); print(json.dumps(summary, indent=1))
