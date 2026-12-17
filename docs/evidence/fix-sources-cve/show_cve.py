# show_cve.py <lo> <hi> [cap]: NVD text + capped commit dump for patch_ref sample rows lo..hi
import json, sys, os
H = os.path.dirname(os.path.abspath(__file__))
rows = json.load(open(f"{H}/sample-cve.json"))["rows"]
nvd = json.load(open(f"{H}/nvd-desc.json"))
lo, hi = int(sys.argv[1]), int(sys.argv[2]); cap = int(sys.argv[3]) if len(sys.argv) > 3 else 60
for i in range(lo, hi + 1):
    r = rows[i]
    if r["stratum"] == "cna_git": continue
    n = nvd.get(r["vuln_key"], {})
    print(f"\n######## [{i}] {r['stratum']} {r['vuln_key']} {r['url']}")
    print("NVD:", " ".join(n.get("desc", "").split())[:450])
    print("PATCH LINKS:", len(n.get("patch", [])), "|", " ".join(n.get("patch", [])[:5])[:300])
    p = f"{H}/commits/{i}.txt"
    if r["repo"].startswith("https://git.kernel.org/"): p = f"{H}/commits/{i}.patch"
    lines = open(p, errors="replace").read().splitlines() if os.path.exists(p) else ["(missing)"]
    print("\n".join(l[:160] for l in lines[:cap] if l.strip()))
