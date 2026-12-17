# show.py <lo> <hi>: advisory text + capped commit dump for sample rows lo..hi
import json, sys, os
E = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
rows = json.load(open(f"{E}/sample-100.json"))["rows"]
pa = json.load(open(f"{E}/sample-pkgadv.json"))[0]["results"]
vu = {r["key"]: r for r in json.load(open(f"{E}/sample-vulns.json"))[0]["results"]}
lo, hi = int(sys.argv[1]), int(sys.argv[2]); cap = int(sys.argv[3]) if len(sys.argv) > 3 else 70
for i in range(lo, hi + 1):
    r = rows[i]; k = r["vuln_key"]
    print(f"\n######## [{i}] {r['tier']} {r['eco']} {k}  {r['url']}")
    v = vu.get(k)
    if v: print("VULN:", v["title"], "|", (v["summary"] or "")[:400])
    seen = set()
    for a in pa:
        if a["vuln_key"] == k and a["summary"] and a["summary"] not in seen:
            seen.add(a["summary"]); print(f"ADV {a['source_id']}:", a["summary"][:300])
    for ev in json.loads(r["evidence"])[:2]:
        op = f"{E}/osv/{ev['sourceId']}.json"
        if os.path.exists(op):
            try: o = json.load(open(op))
            except Exception: continue
            print(f"OSV {ev['sourceId']} ({ev['kind']}):", (o.get("summary") or "")[:200], "||", " ".join((o.get("details") or "").split())[:450])
    p = f"{E}/commits/{i}.txt"
    lines = open(p, errors="replace").read().splitlines() if os.path.exists(p) else ["(missing)"]
    print("\n".join(l[:180] for l in lines[:cap]))
