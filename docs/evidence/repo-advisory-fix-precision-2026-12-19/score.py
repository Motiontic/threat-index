import os
import json,csv,sys,math
s=json.load(open('docs/evidence/staging-2026-12-19-repo-advisories/handcheck/sample.json'))['sample']
st={r['row']:r for r in csv.DictReader(open('docs/evidence/staging-2026-12-19-repo-advisories/handcheck/settled.tsv'),delimiter='\t')}
def idx(rows): return {(r['vuln_key'],r['repo'],r['sha']):r for r in rows}
old=idx(json.load(open(os.environ['DATA'] + '/rows-main.json'))); new=idx(json.load(open(os.environ['DATA'] + '/rows-new.json')))
def wilson(k,n,z=1.96):
  if n==0: return (0,0)
  p=k/n; d=1+z*z/n; c=p+z*z/(2*n); m=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n)); return ((c-m)/d,(c+m)/d)
agree=0; kept=[]; lost=[]
for r in s:
  k=(r['vuln_key'],r['repo'],r['sha']); row=f"r{r['idx']}"; v=st[row]['settled']
  o=old.get(k); n=new.get(k)
  if o and o['confidence']==r['confidence']: agree+=1
  else: print('OLD-MISMATCH',row,r['confidence'],o and o['confidence'])
  nc=n['confidence'] if n else 'absent'
  served = nc in ('medium','high')
  (kept if served else lost).append((row,v,nc,st[row]['error_type']))
print('old reproduces', agree, 'of 100')
y=sum(1 for x in kept if x[1]=='Y'); print('kept',len(kept),'Y',y, 'precision %.3f'%(y/len(kept)), 'wilson', ['%.3f'%w for w in wilson(y,len(kept))])
print('kept non-Y:', [x for x in kept if x[1]!='Y'])
print('dropped Y:', [x for x in lost if x[1]=='Y'])
print('dropped non-Y:', len([x for x in lost if x[1]!='Y']), 'of 25')
# rows served under new rules for these advisories that are not sample rows
sk={(r['vuln_key'],r['repo'],r['sha']) for r in s}
extra=[v for k,v in new.items() if k not in sk and v['confidence'] in ('medium','high')]
print('new-rule medium rows outside sample:', len(extra))
for e in extra: print('  ',e['advisory'],e['sha'][:10],e['kinds'], 'was', old.get((e['vuln_key'],e['repo'],e['sha']),{}).get('confidence','absent'))
