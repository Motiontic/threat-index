# PROOF: production release runbook for December 2026 (`docs/release/2026-12-production.md`)

This PR adds one document and changes no code. The document is the owner's runbook for taking production from the
30 Nov 2026 build (`4076b3d`, #79) to `main`, which is 30 commits ahead. It covers:

1. what changes;
2. the pending migrations;
3. config, caps and the GitHub token;
4. the data steps after the deploy, with write and dollar estimates and an order;
5. the exact owner commands;
6. rollback, with version ids;
7. ranked risks.

## Testing

Every production figure comes from read-only commands run on 19 Dec 2026, 06:45–08:00 UTC, with the owner's existing
wrangler login:

- `wrangler d1 list`;
- `wrangler d1 migrations list <db> --remote` for the six production databases;
- `wrangler deployments list` and `wrangler versions view` for the six Workers;
- `wrangler secret list --name <worker>[-staging]` (names only);
- `wrangler kv key list` (names only);
- `wrangler r2 object get` of the two affected-backfill state files;
- `SELECT COUNT(*)` and other `SELECT`s on `ti_control`, `ti_vulns`, `ti_advisories`, `ti_world` and `ti_users`;
- `GET /v1/health`, `/v1/sources`, `/v1/entries/CVE-2021-44228` and `/v1/fixes` on the production and staging APIs.

The config check ran `fillConfig` from `scripts/wrangler-config.mjs` in memory against the owner's `.env`. It printed
variable names only and wrote no file.

What was not run, and why:

- **No production dry run.** The E2B job dry runs insert a `jobs` row, start a sandbox and write to R2, so they are
  not read-only. Production's 30 Nov ti-api does not know those job kinds anyway.
- **`fix-commits-derive.mjs`'s dry run** is read-only, but production has no `fix_refs` table until `advisories/0006`
  is applied.
- **Nothing was written** to production or staging D1, R2, KV or Queues. Nothing was deployed, and no migration was
  applied. No local server or database was run.

The estimates are staging's measurements from `docs/evidence/`, scaled by production's row counts. Each one names
its source in the runbook.

`pnpm build`: see the PR's Witness build.

## Risk

- **Docs only.** No code, config or migration changes.
- **The runbook names production Worker version ids, table row counts and public URLs** (`mti.motiontic.com`). It
  holds no secret, account id, KV or D1 id, Clerk key, token or email address. The four missing `.env` values are
  named, not copied.
- **The commands are the owner's.** Steps that write production (`migrations apply`, `deploy:production`, `secret
  put`, `start-job`, `--apply`, `rollback`) appear only as commands for the owner to run.
- **Findings the owner should read first** (runbook §7):
  - the `.env` lacks `TI_API_URL`, `TI_APP_URL`, `TI_CLERK_PUBLISHABLE_KEY` and `TI_EMAIL_FROM`, so the deploy
    refuses today;
  - the GitHub token is probably shared with staging;
  - the E2B template must be rebuilt after the deploy;
  - Ubuntu's catch-up runs about 1.6–1.8 M D1 units a day for about 9–12 days.

## How to revert

Revert this PR's commit. It only adds `docs/release/2026-12-production.md` and replaces this file.
