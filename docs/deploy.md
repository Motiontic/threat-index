# Deploying threat-index

Staging and production are Cloudflare Workers deployed by `scripts/deploy.mjs <staging|production>`: it fills
each `wrangler.jsonc`'s `${VAR}` placeholders, applies pending D1 migrations, deploys consumers before
producers and checks `/v1/health`. CI is Witness ([`witness/README.md`](../witness/README.md)). GitHub Actions
is not used: `.github/workflows/ci.yml` and `deploy.yml` are disabled.

## The rules

- Staging deploys only a `main` commit whose Witness build is green.
- Production ships only with the owner's approval, and never from a laptop or a loop.
- Deploy credentials (`CLOUDFLARE_API_TOKEN` and the account values) are never Witness build secrets: any pull
  request's code can read those.

## Staging

1. After a merge, build `main`'s head in Witness and wait for it:

   ```sh
   witness base-deploy --project TI
   witness wait --deployment TI-0 --json
   ```

2. When `TI-0` is green, take the commit it built from `witness status --deployment TI-0 --json` (its stack lists each
   repo's `sha`; not `origin/main`, which may have moved since), and deploy exactly that commit from a clean root checkout, with the staging values in the
   gitignored `.env`:

   ```sh
   C=<the full 40-character commit TI-0 built>
   ( set -e   # stops at the first failed check; nothing after it runs
     git fetch origin
     git checkout --detach "$C"
     test "$(git rev-parse HEAD)" = "$C"
     git merge-base --is-ancestor "$C" origin/main
     pnpm install --frozen-lockfile
     pnpm deploy:staging )
   ```

   `deploy:staging` ends by checking the API's `/v1/health` and the site.

## Production

There is no path yet that keeps every rule above. The proposal (`SPEC.md` of the `witness-ci` loop) is a
release sandbox: `scripts/release.mjs <staging|production> <commit>` creates an E2B sandbox, clones the commit
there, checks it is on `main` (and tagged `v*` for production), runs `make ci` again, and only then gives that
sandbox the Cloudflare token and runs `scripts/deploy.mjs` in it. For production the owner types the short
commit to approve. Until it exists, production waits for the owner's decision between:

- waiting for the release sandbox;
- re-enabling only the GitHub `Deploy` workflow for production (its `production` environment has protection
  rules), as a stopgap; or
- allowing `pnpm deploy:production` from the owner's machine, whose guard refuses a dirty tree, a commit not on
  `origin/main` and unpushed commits.

## What a deploy needs

Names only; values live in the owner's gitignored `.env` (and Wrangler secrets on Cloudflare), never in git.

| Name                                                                                                           | Staging | Production |
| -------------------------------------------------------------------------------------------------------------- | ------- | ---------- |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`                                                                | yes     | yes        |
| `TI_SETTINGS_KV_ID_STAGING` / `TI_SETTINGS_KV_ID`                                                              | yes     | yes        |
| `TI_API_URL_STAGING` / `TI_API_URL`, `TI_APP_URL_STAGING` / `TI_APP_URL`                                       | yes     | yes        |
| `TI_CLERK_ISSUER_STAGING` / `TI_CLERK_ISSUER`, `TI_CLERK_PUBLISHABLE_KEY_STAGING` / `TI_CLERK_PUBLISHABLE_KEY` | yes     | yes        |
| `TI_EMAIL_FROM_STAGING` / `TI_EMAIL_FROM`, `TI_CONTACT_EMAIL`, `TI_ADMIN_USER_IDS`                             | yes     | yes        |
| `TI_OPS_EMAIL`, `TI_OPS_EMAIL_FROM`                                                                            |         | yes        |
