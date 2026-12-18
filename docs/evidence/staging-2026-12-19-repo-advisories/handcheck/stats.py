"""Merge both judges' verdicts with the sample and compute precision with Wilson 95% intervals.

Usage: python3 stats.py <sample.json> <judge1.tsv> <judge2.tsv> <out-dir>
Writes verdicts.tsv and precision.json. Strict precision = Y / (n - U); lenient = (Y + P) / (n - U).
"""
import collections, json, math, sys

Z = 1.959964


def wilson(k, n):
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 3), round(min(1.0, c + h), 3)]


def read(path):
    out = {}
    for line in open(path):
        if not line.strip():
            continue
        row, verdict, reason = line.rstrip('\n').split('\t', 2)
        out[row] = (verdict.strip(), reason.strip())
    return out


def summary(verdicts):
    c = collections.Counter(verdicts)
    judged = len(verdicts) - c['U']
    return {
        'counts': {k: c[k] for k in 'YPNU'},
        'judged': judged,
        'strict_precision_Y': round(c['Y'] / judged, 3) if judged else None,
        'wilson95_strict': wilson(c['Y'], judged),
        'lenient_precision_YP': round((c['Y'] + c['P']) / judged, 3) if judged else None,
        'wilson95_lenient': wilson(c['Y'] + c['P'], judged),
    }


def kappa(a, b):
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = collections.Counter(a), collections.Counter(b)
    pe = sum(ca[k] * cb[k] for k in 'YPNU') / (n * n)
    return round((po - pe) / (1 - pe), 3) if pe < 1 else None


def main(sample_path, j1_path, j2_path, out):
    sample = json.load(open(sample_path))
    j1, j2 = read(j1_path), read(j2_path)
    rows = sample['sample']
    v1 = [j1[f"r{r['idx']}"][0] for r in rows]
    v2 = [j2[f"r{r['idx']}"][0] for r in rows]
    with open(f'{out}/verdicts.tsv', 'w') as f:
        f.write('row\tvuln_key\tghsa\trepo\tsha\tkind\tconfidence\tjudge1\tjudge2\tjudge1_reason\tjudge2_reason\n')
        for r, a, b in zip(rows, v1, v2):
            ghsa = next(e['sourceId'] for e in r['evidence'] if e['source'] == 'github-repo-advisories')
            k = f"r{r['idx']}"
            f.write('\t'.join([k, r['vuln_key'], ghsa, r['repo'], r['sha'], r['kind'], r['confidence'], a, b, j1[k][1], j2[k][1]]) + '\n')
    both = [a == 'Y' and b == 'Y' for a, b in zip(v1, v2)]
    by_kind = {}
    for kind in sorted({r['kind'] for r in rows}):
        idx = [i for i, r in enumerate(rows) if r['kind'] == kind]
        by_kind[kind] = {'n': len(idx), 'judge1': summary([v1[i] for i in idx]), 'judge2': summary([v2[i] for i in idx])}
    doc = {
        'stratum': sample['stratum'],
        'population': sample['population'],
        'population_sha256': sample['population_sha256'],
        'seed': sample['seed'],
        'n': len(rows),
        'verdict_scheme': 'Y fix, P partial/companion, N not the fix, U cannot tell; strict precision = Y/(n-U)',
        'agreement': sum(a == b for a, b in zip(v1, v2)),
        'cohen_kappa': kappa(v1, v2),
        'judge1': summary(v1),
        'judge2': summary(v2),
        'both_judges_Y': {'k': sum(both), 'n': len(rows), 'precision': round(sum(both) / len(rows), 3), 'wilson95': wilson(sum(both), len(rows))},
        'by_kind': by_kind,
        'disagreements': [{'row': f"r{r['idx']}", 'judge1': a, 'judge2': b} for r, a, b in zip(rows, v1, v2) if a != b],
    }
    json.dump(doc, open(f'{out}/precision.json', 'w'), indent=1)
    print(json.dumps({k: doc[k] for k in ('agreement', 'cohen_kappa', 'judge1', 'judge2', 'both_judges_Y')}, indent=1))
    print('disagreements', doc['disagreements'])


if __name__ == '__main__':
    main(*sys.argv[1:5])
