import os
import json,subprocess,time,csv,re
s=json.load(open('docs/evidence/staging-2026-12-19-repo-advisories/handcheck/sample.json'))['sample']; adv=json.load(open(os.environ['DATA'] + '/advisories.json'))
st={r['row']:r['settled'] for r in csv.DictReader(open('docs/evidence/staging-2026-12-19-repo-advisories/handcheck/settled.tsv'),delimiter='\t')}
def gh(p):
  time.sleep(0.3); r=subprocess.run(['gh','api',p,'--jq','.status'],capture_output=True,text=True); return r.stdout.strip() if r.returncode==0 else None
out={}
for r in s:
  repo=r['repo'].split('github.com/')[1]; a=adv[f"{repo} {r['evidence'][0]['sourceId']}"]
  vers=[]
  for v in a.get('vulnerabilities') or []:
    m=re.match(r'^\s*(?:>=\s*)?v?([0-9][0-9A-Za-z.+_-]{0,63})\s*$', v.get('patched_versions') or '')
    if m and m.group(1) not in vers: vers.append(m.group(1))
  res=[]
  for ver in vers[:3]:
    found=None
    for tag in (f'v{ver}',ver):
      stt=gh(f'repos/{repo}/compare/{tag}...{r["sha"]}')
      if stt: found=(tag,stt); break
    res.append((ver,found))
  out[f"r{r['idx']}"]=res
  print(f"r{r['idx']}",st[f"r{r['idx']}"],res,flush=True)
json.dump(out,open(os.environ['DATA'] + '/compare.json','w'))
