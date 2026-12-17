# Stratified random sample of fix_commits rows for the hand check.
# Strata: confidence tier (high 34 / medium 33 / low 33), then the row's first ecosystem
# (proportional allocation, largest remainder). Seed fixed and recorded.
import json, random, sys, collections
SEED = 20261217
rows = json.load(open(sys.argv[1]))[0]["results"]
rng = random.Random(SEED)
alloc = {"high": 34, "medium": 33, "low": 33}
out = []
for tier, n in alloc.items():
    pop = [r for r in rows if r["confidence"] == tier]
    by = collections.defaultdict(list)
    for r in pop:
        ecos = json.loads(r["ecosystems"] or "[]")
        by[ecos[0] if ecos else "(none)"].append(r)
    total = len(pop)
    quotas = {e: n * len(v) / total for e, v in by.items()}
    base = {e: int(q) for e, q in quotas.items()}
    left = n - sum(base.values())
    for e in sorted(quotas, key=lambda e: (-(quotas[e] - base[e]), e))[:left]:
        base[e] += 1
    for e in sorted(base):
        if base[e]:
            grp = sorted(by[e], key=lambda r: (r["vuln_key"], r["repo"], r["ref"]))
            for r in rng.sample(grp, base[e]):
                out.append({"tier": tier, "eco": e, **r})
    print(tier, total, {e: base[e] for e in sorted(base) if base[e]}, file=sys.stderr)
json.dump({"seed": SEED, "alloc": alloc, "rows": out}, open(sys.argv[2], "w"), indent=1)
