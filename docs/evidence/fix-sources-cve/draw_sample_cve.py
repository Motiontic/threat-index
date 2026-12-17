# draw_sample_cve.py <cve-rows.jsonl> <out.json>: 100 cna_git rows (simple random) and 100 patch_ref rows
# (50 medium, 50 low), seed 20261217, from the rows the fix-sources-cve parsers derive on the real inputs.
import json, random, sys
SEED = 20261217
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
rows.sort(key=lambda r: (r["origin"], r["vuln_key"], r["repo"], r["ref"]))
rng = random.Random(SEED)
cna = [r for r in rows if r["origin"] == "cna_git"]
med = [r for r in rows if r["origin"] == "patch_ref" and r["confidence"] == "medium"]
low = [r for r in rows if r["origin"] == "patch_ref" and r["confidence"] == "low"]
pick = lambda pool, n: [pool[i] for i in sorted(rng.sample(range(len(pool)), n))]
sample = [dict(r, stratum="cna_git") for r in pick(cna, 100)] + \
         [dict(r, stratum="patch_ref/medium") for r in pick(med, 50)] + \
         [dict(r, stratum="patch_ref/low") for r in pick(low, 50)]
json.dump({"seed": SEED, "population": {"cna_git": len(cna), "patch_ref/medium": len(med), "patch_ref/low": len(low)},
           "rows": sample}, open(sys.argv[2], "w"), indent=1)
print({"cna_git": len(cna), "med": len(med), "low": len(low), "sample": len(sample)})
