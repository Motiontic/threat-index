# fix-sources-cve: fix commits from the CVE List (kernel git ranges) and patch-tagged CVE/NVD references

SPEC: `SPEC.md`. Part 1 (staging numbers and precision for #80) is in `docs/evidence/fix-commits-2026-12-17/`.

## What changes

- Every `fix_commits` row gets an `origin`:
  - `advisory`: OSV and GitHub Advisory records, as #80 built them.
  - `cna_git`: a CVE record's `versionType: "git"` ranges. The Linux kernel CNA gives the fixing commit per stable
    branch.
  - `patch_ref`: a CVE List or NVD reference tagged `patch` that is a git commit or PR link.
  - Each row's confidence comes from its own origin's evidence only. A CVE source agreeing with an advisory never
    raises the advisory row, and derived rows are never mixed into the gold set.
- `/v1/fixes` takes `origin` (default `advisory`, so existing callers see exactly what #80 served). Items and
  `fixCommits` carry `origin`; MCP `mti_find_fixes` takes and returns it.
- Parsers: `cve-json5` and `nvd` emit fixes. NVD emits an active `nvd` advisory record for a CVE with a patch git
  link; until now it emitted only rejected ones. Kernel URL forms (`git.kernel.org/stable/c/…`, `/linus/…`, cgit)
  are recognised for CVE records only; OSV extraction is unchanged.
- Migration `advisories/0007_fix_origin.sql`: `origin` column (default `advisory`, CHECK) and index
  `fix_commits_by_origin`.
- New E2B job `fix-commits-backfill-cve`. Inputs: the kernel CNA's vulns.git snapshot from git.kernel.org and NVD's
  yearly feeds from nvd.nist.gov. It never reaches GitHub, and its sandbox egress is the API plus those two hosts.
  It refuses to start if github.com or 1.1.1.1 answers. Kernel files carry no dates, so it takes them from NVD.
  It has its own state, a daily cap of 300,000 units, and a dry run.
- Out of scope, as briefed: Debian (waits for its licence answer), Ubuntu (share-alike), vendor patches (MSRC KBs).

## Testing

- `pnpm build` (Biome, check-no-fetch, `tsc`, vitest): **1 failed | 2077 passed | 2 skipped** (164 files).
  - The failure is `e2b/jobs/src/launch.test.ts > supervise > a real out-of-memory abort under a small heap is
    reported as such`. It fails the same way on `main` in the root checkout (`npx vitest run
    e2b/jobs/src/launch.test.ts -t out-of-memory`: 1 failed) and does not touch this change. It is not fixed or
    skipped here.
- New tests:
  - `packages/parsers/test/fixes-cve.test.ts`: AC1–5 and AC7. Uses a real kernel record (CVE-2024-14027) and a
    real NVD record (CVE-2024-29041).
  - `packages/core/src/fix-commits.test.ts`, new `origin` block: AC6.
  - `apps/api/test/fixes-params.test.ts`, new `origin` block: AC9, pure part.
  - `apps/mcp/test/fix-format.test.ts`, new kernel/origin block: AC7.
  - `e2b/jobs/src/jobs/fix-commits-backfill-cve.test.ts`: AC10. Covers the dry run, the real run, a second walk
    that writes 0, cap-stop-and-resume ending equal to one run, refusal when github.com answers, state
    validation, and the streaming feed reader (chunk boundaries, truncation, size cap).
- **Test changes to existing tests (reported on their own):** five expectations changed in
  `apps/api/test/fixes-params.test.ts` (defaults, keyset binds and `toFixItem` output, plus the `row()` helper),
  `apps/mcp/test/fix-format.test.ts` (canonical item) and `packages/core/src/fix-commits.test.ts` (built row). The
  reason is the same for all five: rows and items gained the required field `origin` (value `advisory` for every
  #80 row), and the API query gained one bound placeholder, `AND origin = ?`, after the cursor. No assertion was
  removed or loosened. `e2b/jobs/src/start-job.test.ts` is unchanged; the `--dry-run` error message gained the new
  kind and still matches its regex.
- Hand check (SPEC E): `docs/evidence/fix-sources-cve/README.md`. Seed 20261217; 100 rows per new origin, drawn
  from the rows this branch's code derives on the real kernel snapshot and NVD feeds (2002–2026).
  - `cna_git`: **100/100** (Wilson 95% interval 96.3–100%). This is a mechanical check (commit exists, subject
    equals the CVE title) plus 10 rows read by hand.
  - `patch_ref` medium: **41/47 = 87.2%** (74.8–94.0%; 3 unreadable).
  - `patch_ref` low: **46/50 = 92.0%** (81.2–96.8%).
  - `patch_ref` weighted by tier size: **88.3%**.
- Population on the real inputs: **112,225 `cna_git` rows** (21,034 kernel CVEs; 318 more lack NVD dates) and
  **15,617 `patch_ref` rows** (11,972 medium, 3,645 low) from 35,335 NVD records. A further 16,196 commits stay
  `advisory`.
- Not run here: the Workers-pool tests (AC8: migration on a fresh D1; AC9: `/v1/fixes` on D1). This Mac may not
  run Miniflare; they need a loop sandbox or Witness (lane A). No staging preview or backfill has run for this
  branch.

## Risk

- **Sensitive paths (need the owner):**
  - `packages/db/migrations/advisories/0007_fix_origin.sql`: a new column and index on `fix_commits`. A
    `fix_commits` row's meter cost rises from 3 to 4 units.
  - `apps/api/src/lib/e2b.ts`: new egress hosts `git.kernel.org` and `nvd.nist.gov`, for the new job kind only.
  - `apps/api/src/lib/presign.ts`: the job's state prefix.
  - `apps/api/src/routes/internal-jobs.ts`: the new kind may read `fix_refs` and take `dryRun`.
  - `apps/mcp/src/instructions.ts`, `apps/mcp/src/tools/fix-format.ts`, `apps/mcp/src/tools/mti_find_fixes.ts`:
    the `origin` input and output. An item with an unknown origin is dropped; a missing origin reads as
    `advisory`.
  - `gloop risk fix-sources-cve` lists these 7 paths.
- **Shared file:** `biome.json` gains `!docs/evidence`, so Biome leaves evidence files byte-for-byte as recorded.
- **Visible change:** entry pages show an active `nvd` advisory row for CVEs NVD links a patch commit to, and a
  `cve-list` advisory row for kernel CVEs. Both are accurate, but they add about 35,000 + 21,000 advisory rows when
  backfilled.
- **Volume:** a full backfill sends about 128,000 `fix_refs` rows at about 6 units each (2 for the row, 4 for the
  derived `fix_commits` estimate), roughly 760,000 units. At the 300,000 daily cap that is about 3 days.
- **Dates:** kernel rows written by the backfill carry NVD's dates. When the 3-hourly `cve-list` run later reads
  the same CVE from cvelistV5, its dates may differ, and the rows are rewritten once.
- **Origin precedence:** a commit named by an advisory and by a CVE source stays `advisory`, with #80's
  confidence. The CVE evidence still appears in `evidence[]`.
- GitHub: no new code path requests a GitHub host; `check-no-fetch` passes. The hand check did GitHub traffic from
  the operator's machine: 97 anonymous shallow fetches and 3 `.patch` page reads, paced. The evidence README
  records that the 3 page reads go against `docs/fix-commits.md` rule 3.

## How to revert

- Revert the PR. Migration 0007's column stays and defaults to `advisory`; code without this change ignores it.
- To remove the new rows from staging, run a new migration with `DELETE FROM fix_refs WHERE source IN
  ('cve-list','nvd')` and `DELETE FROM fix_commits WHERE origin <> 'advisory'`.
- Stop starting `fix-commits-backfill-cve` and delete `lake/state/fix-commits-backfill-cve/`.

## Open for the owner

1. Approve the sensitive paths above, and run the Workers tests in Witness (lane A).
2. On staging: `pnpm preview --migrate`, deploy, a dry run of `fix-commits-backfill-cve`, then the fill (about 3
   days).
3. Decide whether `patch_ref` keeps two tiers: low scored higher than medium in the sample.
4. Decide whether `cna_git` may count as gold. It is 100/100 here, but it is kept separate as briefed.
5. Non-kernel CVE List patch links are not backfilled; that needs the cvelistV5 archive, which is on GitHub. They
   arrive through the live `cve-list` run going forward.
6. Production waits for lane A and owner approval.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
