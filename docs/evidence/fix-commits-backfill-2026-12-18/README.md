# fix_commits backfill on staging, 18 Dec 2026 (#104)

PR #104 made every `fix_refs` write derive `fix_commits` (the collector's in-Worker step had not) and added
`scripts/fix-commits-derive.mjs`. This is its first staging apply. It ran from a clean checkout of `main` at
`e7c55c741455f498f841602a68270087b5a55271`, from a laptop through `wrangler d1 execute --remote`. The code is **not
deployed** to staging yet: once deployed, the collector would derive github-repo-advisories refs, which wait for the
precision PR (their refs measured 0.750 in #105). github-repo-advisories was left out here for the same reason.

```sh
node scripts/fix-commits-derive.mjs --env staging --exclude-source github-repo-advisories          # dry run
node scripts/fix-commits-derive.mjs --env staging --exclude-source github-repo-advisories --apply
```

Files: `dry-run.txt` and `apply.txt` (the script's output), `fix-commits-before.json` and `fix-commits-after.json`
(the snapshot queries below, wrangler's JSON).

## Dry run

Same as the #104 dry run on its head `936138d`, with no new arrivals in between: 449 of 63,443 keys left out (every
key a github-repo-advisories row names); 751 keys, 2,009 upserts (1,989 new), 0 deletes; gold +1,379, silver +457,
no grade lowered.

| source             | keys | fix_refs derived | upserts | new rows | gold + | silver + |
| ------------------ | ---: | ---------------: | ------: | -------: | -----: | -------: |
| cve-list           |  727 |            1,938 |   1,954 |    1,938 |  1,379 |      452 |
| github-advisory-db |   15 |               39 |      42 |       39 |      0 |        0 |
| nvd                |    7 |                9 |      12 |        9 |      0 |        5 |
| osv                |   15 |                6 |      25 |        6 |      0 |        0 |

## Apply

751 keys, 2,009 upserts, 0 deletes, 76 rounds (38 batches of 20 keys; each derive is a write round and a re-read
that finds nothing). Planned again afterwards: 0 keys left to derive.

`fix_refs` rows with no `fix_commits` row for the same vuln, repo and ref:

| source                 | fix_refs | before | after |
| ---------------------- | -------: | -----: | ----: |
| cve-list               |  114,221 |  1,938 |     0 |
| github-advisory-db     |   37,877 |     39 |     0 |
| github-repo-advisories |    1,078 |    872 |   872 |
| nvd                    |   90,311 |     10 |     1 |
| osv                    |   20,813 |      6 |     0 |

The nvd row left is a pull request on `git.spip.net` (CVE-2026-33549, `pr:131`): no known pull-request page for that
host, so no row is stored. github-repo-advisories is unchanged, as intended.

## fix_commits by grade, before and after

By origin (every row once):

| origin    | grade  |  before |   after | change |
| --------- | ------ | ------: | ------: | -----: |
| advisory  | none   |  38,218 |  38,263 |    +45 |
| advisory  | silver |   8,224 |   8,224 |      0 |
| cna_git   | gold   | 112,264 | 113,643 | +1,379 |
| cna_git   | silver |       0 |       6 |     +6 |
| patch_ref | none   |   2,493 |   2,601 |   +108 |
| patch_ref | silver |  12,954 |  13,405 |   +451 |

In all +1,989 rows: gold +1,379, silver +457, ungraded +153; no row lost a grade. The 6 `cna_git` silver rows are
the non-kernel CNA rows (openthread, internxt/drive-server-wip, valvesoftware/source-sdk-2013, hauxir/imgpush,
zhinianboke/xianyu-auto-reply, zlib-ng/minizip-ng): gold stays kernel `cna_git` only. Every `cna_git` gold row is in
the kernel's trees.

By source named in a row's evidence (a row named by two sources counts in both; evidence is capped per row, so these
are rows whose stored evidence names the source):

| source             | grade  |  before |   after | change |
| ------------------ | ------ | ------: | ------: | -----: |
| cve-list           | gold   | 112,264 | 113,643 | +1,379 |
| cve-list           | silver |       3 |     467 |   +464 |
| cve-list           | none   |       0 |     111 |   +111 |
| github-advisory-db | silver |   7,647 |   7,647 |      0 |
| github-advisory-db | none   |  30,101 |  30,140 |    +39 |
| nvd                | gold   |  60,993 |  60,993 |      0 |
| nvd                | silver |  16,708 |  16,714 |     +6 |
| nvd                | none   |  12,597 |  12,603 |     +6 |
| osv                | silver |   8,195 |   8,195 |      0 |
| osv                | none   |  11,174 |  11,180 |     +6 |

Queries (ti_advisories_staging):

```sql
SELECT origin, COALESCE(grade,'none') AS grade, COUNT(*) AS n FROM fix_commits GROUP BY 1,2 ORDER BY 1,2;
SELECT json_extract(e.value,'$.source') AS source, COALESCE(c.grade,'none') AS grade,
       COUNT(DISTINCT c.vuln_key||' '||c.repo||' '||c.ref) AS n
  FROM fix_commits c, json_each(c.evidence) e GROUP BY 1,2 ORDER BY 1,2;
```

The writes went through `writeRowsOnly` at steady priority and are counted in `ti_control.budget`.

## Still to do

- Deploy #104 to staging only after the github-repo-advisories precision PR lands; then derive that source's 449 keys
  (`--source github-repo-advisories`, dry run first).
- Production: the owner's approval and `--confirm-production`.
