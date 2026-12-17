# Gold grade: precision check (2026-12-17)

Owner decision of 2026-12-17: gold = `cna_git` commits plus `advisory` `high` commits that do not rest on an
OSS-Fuzz bisection alone; gold is claimed only at 95% or higher measured precision. This folder measures it.

## Population

`draw_gold.py` (run on the operator's machine) builds the gold set from two saved inputs:

- the staging `fix_commits` dump of 2026-12-17 07:24 UTC (all `advisory` rows; see `../../fix-commits-2026-12-17/`);
- `cve-rows.jsonl`, the `cna_git` and `patch_ref` rows the new code derives from the kernel snapshot and the NVD
  feeds (sha256 `4c7a10c7…`, see `../README.md`).

| Step                                                                            | Rows    |
| ------------------------------------------------------------------------------- | ------- |
| advisory `high` rows on staging                                                 | 12,674  |
| minus PRs and short or truncated SHAs (no longer stored)                        | −33     |
| minus rows named only by OSS-Fuzz records, one by a GIT range (`bisected`)     | −4,655  |
| advisory gold                                                                   | 7,986   |
| `cna_git` rows (all 40-hex; none also an advisory row)                          | 112,225 |
| **gold total**                                                                  | 120,211 |

The population hash (sorted `(vuln_key, repo, ref)`) is in `sample-gold.json`.

## Sample

Simple random sample, **n = 60, seed 20261217**: `random.Random(20261217).sample(population, 60)` over the
population sorted by `(vuln_key, repo, ref)`. It drew 55 `cna_git` rows and 5 advisory rows (the population is
93.4% `cna_git`). The sample is `sample-gold.json`.

## How each row was read

- Kernel rows (55): the commit page MTI serves (`https://git.kernel.org/stable/c/<sha>`, which redirects to the cgit
  `commit/?id=` page), read once per row, 1 second apart, and turned into text by `cgit_text.py`. No `.patch` or
  `.diff` page was used. All 55 pages loaded, so every served kernel `url` resolved. An attempt to shallow-fetch
  the kernel repo with git was stopped: each fetch pulled hundreds of MB of trees.
- Advisory rows (5, all on GitHub): anonymous shallow `git fetch` (`../../fix-commits-2026-12-17/fetch_one.sh`),
  2 seconds apart. 5 fetches in all; no GitHub API, `.patch` or `.diff` page.
- Vulnerability text: the kernel CNA record in vulns.git (title and description) for the kernel rows, and the NVD
  feed description for the others.
- Each row became a packet: the text, the repo and SHA, the commit message and a capped diff. The packets are not
  committed (they hold third-party code); their sha256 hashes are in `packets-sha256.json`.

## Two judges

- **Judge 1**: the operator, who read every packet (`judge1-verdicts.tsv`). Mechanical cross-check on the kernel rows:
  all 55 commit subjects equal the CVE titles exactly.
- **Judge 2**: a separate fresh-context agent that was given only the packets directory and the verdict rules, and
  never saw judge 1's verdicts (`judge2-verdicts.tsv`).
- Verdicts: **Y** the fix (a stable backport counts), or one commit of a multi-commit fix; **P** partial,
  companion or preparatory; **N** not the fix; **U** cannot tell.

## Result (`precision-gold.json`)

| | n | Y | P | N | U |
| --- | --- | --- | --- | --- | --- |
| Judge 1 | 60 | 60 | 0 | 0 | 0 |
| Judge 2 | 60 | 60 | 0 | 0 | 0 |

- Agreement 60/60; no disagreements. Cohen's kappa is undefined (both judges used one class only).
- **Gold precision 60/60 = 100%, 95% Wilson interval 94.0–100%.**
- By stratum: `cna_git` 55/55, advisory 5/5.
- The point estimate clears 95%. The interval's lower bound (94.0%) does not: with no errors, 73 rows are needed to
  push the lower bound to 95%. Earlier, separate samples of the same strata agree: `cna_git` 100/100 (`../README.md`)
  and advisory high non-OSS-Fuzz 20 Y + 1 P of 21 (`../../fix-commits-2026-12-17/`).
- Judge 2 named its weakest calls: row 36 (the MLflow CVE text is vague), rows 51, 53 and 56 (the diff was cut in
  the packet), and row 26 (part of the diff cut). It still gave all of them Y.

## Not verified

- Whether each commit makes a failing test pass: nothing was run; this is a reading check.
- 5 advisory rows is too few to measure the advisory stratum on its own; it rests on the earlier 21-row sample.
- Commit pages on non-forge hosts: the templates were probed on 2026-12-17 with one commit each. These loaded
  (HTTP 200): googlesource, invent.kde.org, code.videolan.org, git.openldap.org, salsa.debian.org, 0xacab.org,
  foss.heptapod.net, git.osgeo.org (Gitea), git.robur.coop, code.qt.io (cgit), sourceware.org, git.qemu.org,
  gitbox.apache.org, thekelleys.org.uk, w1.fi and git.libssh.org. These refused an automated client or failed:
  git.ghostscript.com (401), sourceforge.net (403), cgit.freedesktop.org (418), git.gnupg.org (429),
  git.savannah.gnu.org (502), git.drupalcode.org (406), and edugit.org and lab.louiz.org (no answer). Their
  templates follow each host's documented page form but were not seen to load.
