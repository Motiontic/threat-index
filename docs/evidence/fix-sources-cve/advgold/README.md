# Advisory gold: precision check (2026-12-17)

Only 5 of the 60 rows in the first gold sample (`../gold/`) were advisory rows, so that sample says almost nothing
about the advisory part of gold. This folder measures that part by itself.

## Population and sample

- Population: advisory gold. These are the 7,986 `advisory` `high` rows in the staging dump of 2026-12-17
  07:24 UTC that have a 40-hex SHA and do not rest on an OSS-Fuzz bisection alone. The rule is the same as in
  `../gold/draw_gold.py`. The population hash is in `sample-advgold.json` (`population_sha256`).
- Rows excluded: the 5 advisory rows already judged in `../gold/sample-gold.json`, leaving 7,981 candidates.
- Sample: simple random, **n = 60, seed 20261218**. The draw is `random.Random(20261218).sample(candidates, 60)`
  over the population sorted by `(vuln_key, repo, ref)` (`draw_advgold.py`). All 60 rows are CVEs on github.com.

## How each row was read

- Commits: one anonymous shallow `git fetch` per row, at most 2 at a time and 2 seconds apart
  (`../../fix-commits-2026-12-17/fetch_one.sh`). That makes 60 fetches in all. No GitHub API, `.patch` page or
  `.diff` page was used.
  - Row 28 failed: the server answered "not our ref", so the stored SHA is not reachable in that repo.
- Vulnerability text: the NVD feed description for each CVE. None was missing.
- Packets: each packet holds the text, the repo and SHA, the commit message, the file stat and a capped diff. The
  packets are not committed because they hold third-party code; their sha256 hashes are in `packets-sha256.json`.
- Judges: the same two-judge setup as `../gold/`.
  - Judge 1 was the operator, who read every packet.
  - Judge 2 was a separate fresh-context agent. It was given only the packets and the verdict rules, and it never
    saw judge 1's verdicts.
  - Judge 2 finished first, and judge 1 was **not blind** to it. Before judging, the operator had seen judge 2's
    counts and its reasons for rows 12, 28, 37 and 45. The agreement below is therefore not an independent
    agreement measure. Judge 1 still read every packet itself. For row 45 it checked the claim against the OSV
    records instead of relying on judge 2's memory.
- Verdicts: **Y** = the fix, a backport, or one commit of a multi-commit fix; **P** = partial, companion or
  preparatory; **N** = not the fix; **U** = cannot tell. Strict precision counts only Y and leaves U out.

## Result (`precision-advgold.json`)

|         | n  | Y  | P | N | U |
| ------- | -- | -- | - | - | - |
| Judge 1 | 60 | 56 | 1 | 2 | 1 |
| Judge 2 | 60 | 56 | 1 | 2 | 1 |

The two judges agreed on all 60 rows.

**Advisory gold precision: 56/59 = 94.9%, 95% Wilson interval 86.1–98.3%.** That is under the 95% bar. If the 5
advisory rows from the first sample are pooled in, it is 61/64 = 95.3% (87.1–98.4%). Either way, the interval is too
wide to say whether the true precision is above or below 95%.

The four rows that are not Y have four different causes:

| Row | CVE            | Verdict | Cause                                                                                                                                                                                                                                                                         |
| --- | -------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 12  | CVE-2025-4573  | P       | The Mattermost commit has only the LDAP test data, CI and i18n changes. The validation code is not in it.                                                                                                                                                                       |
| 28  | CVE-2023-48795 | U       | The SHA is not in `connectbot/sshlib`. Three records (a GHSA, a JLSEC and a PYSEC) copy the same reference list, which is what made the row `high`.                                                                                                                          |
| 37  | CVE-2026-45739 | N       | The commit added GraphiQL URL sharing. It introduced the bug instead of fixing it.                                                                                                                                                                                             |
| 45  | CVE-2021-39216 | N       | The commit fixes GHSA-4873-36h9-wv49, which by its title is CVE-2021-39218. The CVE-2021-39216 advisory (GHSA-v4cp-h94r-m7xf) names commit `10199873`. In OSV, each of that release's advisories lists every one of its CVEs as an alias. This was checked on api.osv.dev on 2026-12-17. |

The misses are not tied to one kind of evidence: they include `ref_fix`, `git_range` and `ref_web`-only rows.

## By stratum and weighted

The gold total is weighted by stratum size: 112,225 `cna_git` rows (0.9336) and 7,986 advisory rows (0.0664).

| Stratum           | Measured                                                     | Precision | 95% Wilson   |
| ----------------- | ------------------------------------------------------------ | --------- | ------------ |
| `cna_git` (kernel) | 55/55 (`../gold/`)                                           | 100%      | 93.5–100%    |
| `cna_git` (kernel) | 155/155 (pooled with the earlier 100/100 hand check)        | 100%      | 97.6–100%    |
| advisory          | 56/59 (this sample)                                          | 94.9%     | 86.1–98.3%   |
| advisory          | 61/64 (pooled with the 5 advisory rows of `../gold/`)       | 95.3%     | 87.1–98.4%   |
| **gold, weighted** | 55/55 and 56/59                                              | **99.7%** | 93.0–99.9%\* |
| **gold, weighted** | 155/155 and 61/64                                            | **99.7%** | 96.9–99.9%\* |

\* This is each stratum's Wilson bounds weighted by stratum size. It is conservative and is not a joint interval.

## Proposed cut

Advisory gold measured 94.9%, under the owner's 95% bar, so these rows should not be called gold as things stand.
The proposal is in `../../../../PROOF.md` under "Advisory gold". It needs the owner's call before any code changes.

## Not verified

- Whether each commit makes a failing test pass. Nothing was run; this was a reading check.
- Row 36: the commit is the named PyTorch patch, but the stored repo is a personal fork (`timocafe/tewart-pytorch`),
  not `pytorch/pytorch`. Both judges gave it Y because the commit is right, but a buyer who fetches from the stored
  repo URL gets a fork.
- Row 45 rests on the two OSV records read on 2026-12-17. The upstream wasmtime repository was not checked.
