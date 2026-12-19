# Deploying threat-index

Staging and production are Cloudflare Workers deployed by `scripts/deploy.mjs <staging|production>`: it fills
each `wrangler.jsonc`'s `${VAR}` placeholders, applies pending D1 migrations, deploys consumers before
producers and checks `/v1/health`. CI is Witness ([`witness/README.md`](../witness/README.md)). The GitHub
workflows (`.github/workflows/ci.yml`, `deploy.yml`) are kept as a dormant fallback: disabled, with `ci.yml`
running the same `make ci`, so they can be switched back on. On Actions, though, `make ci` runs the PR's own `scripts/ci/run.sh`:
there is no copy from `main` and no gate-files report, so a PR can change its own check.

## The rules

- Staging deploys only a `main` commit whose Witness build is green.
- Production ships only with the owner's approval, and never from a laptop or a loop.
- Deploy credentials (`CLOUDFLARE_API_TOKEN` and the account values) are never a build secret on a Witness
  project that builds pull requests: any pull request's code can read those.

## Staging

1. After a merge, build `main`'s head in Witness and wait for it:

   ```sh
   witness base-deploy --project MTI   # prints the deployment id, MTI-<n>
   witness wait --deployment MTI-<n> --json
   ```

2. When `MTI-<n>` is green, take the commit it built from `witness status --deployment MTI-<n> --json` (its stack lists each
   repo's `sha`; not `origin/main`, which may have moved since), and deploy exactly that commit from a clean root checkout, with the staging values in the
   gitignored `.env`:

   ```sh
   C=<the full 40-character commit MTI-<n> built>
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

**The owner's chosen path:** production deploys through Witness, with `scripts/deploy.mjs`, from a separate
release project (key `MTI-REL`) that never builds pull requests. Only the owner starts it, with a `witness
base-deploy` of a `v*` tag on `main`; it runs `make ci` again and then `scripts/deploy.mjs production`, with
`CLOUDFLARE_API_TOKEN` (a production-only token) as its only build secret. The CI project `MTI` never holds
the token.

**Blocked: Witness cannot run such a project yet** (checked in the Witness source, `csakash/witness` at
`13bcefe`, 17 Dec 2026). Until it can, the token goes on no Witness project and production is not set up.

- Every project builds pull requests. A `pull_request` event reconciles every project that has the repo
  (`apps/api/src/features/consumer.ts`), and every open PR from the same repo becomes a deployment in each of
  them; only fork PRs are skipped. A PR's base branch only ranks PRs, it does not filter them
  (`packages/resolver/src/graph.ts`). The one way to stop PR builds is `deployable: false`
  (`apps/api/src/features/reconcile.ts`).
- `base-deploy` needs a deployable repo: it refuses with "has no deployable repo" otherwise
  (`apps/api/src/routes/base-deploy.ts`). So a project that can run `base-deploy` also builds every PR in its
  repos, and a PR's code can read its build secrets.
- `base-deploy` builds each repo's target branch head; it takes no tag or commit.

What Witness needs before `MTI-REL` can exist: a per-project switch that turns PR builds off, and a
`base-deploy` of a given tag or commit (or a release branch only the owner can push). Then the release
project's build is `make ci` followed by `node scripts/deploy.mjs production`, whose `productionGuard` refuses a
commit that is not on `origin/main`.

A workaround exists today, not built here and only the owner's to choose: a release project whose only repo is
a separate private repo that only the owner can push to or open PRs on, whose build clones `threat-index` at a
`v*` tag. PR builds would still be on for that repo, so its safety rests on who can open PRs there.

**Until then** production does not ship from this repo's tooling. If a production deploy can't wait, the
owner's stopgaps are: switching on the dormant GitHub `Deploy` workflow for a production run only (its
`production` environment has protection rules), or an owner-approved `pnpm deploy:production` from the owner's
machine (its guard refuses a dirty tree, a commit not on `origin/main` and unpushed commits). Both are the
owner's call, case by case.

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
| `TI_FIRST_LOAD_DAILY_CAP_STAGING` (see below)                                                                  | opt.    |            |
| `TI_AFFECTED_RECOVER_DAILY_CAP_STAGING` / `TI_AFFECTED_RECOVER_DAILY_CAP` (see below)                          | opt.    | opt.       |

## The first-load write cap

ti-loader stops first-load writes for the day once the D1 write meter (`budget` in `ti_control`) reaches the
first-load cap; steady writes are always counted and never stopped. The cap is the loader's
`FIRST_LOAD_DAILY_CAP` var. Unset, it is 1,000,000 (`packages/core/src/budget.ts`). Production sets nothing, so
production stays at 1,000,000.

To set it for staging, put a whole number from 10,000 to 50,000,000 in the owner's gitignored `.env` and deploy
staging as above (`pnpm deploy:staging` fills the var into `ti-loader-staging`'s config):

```sh
TI_FIRST_LOAD_DAILY_CAP_STAGING=3000000
```

- Digits only: no separators, sign, spaces or exponent. A bad value is not used: the loader falls back to
  1,000,000 and logs `first_load_cap_invalid` (without the value). Remove the line and redeploy to go back to
  the default.
- Set it through `.env` and a deploy, not the dashboard: `wrangler deploy` replaces dashboard vars.
- Changing the cap never resets or edits the meter. It only moves the line first-load stops at, and it takes
  effect from the next queue invocation. Chunks already deferred still wake just after 00:00 UTC.
- The watchdog's 80% warning is against the 1,600,000 daily limit, not this cap, so a cap above 1,280,000 can
  set it off.

## The affected-backfill recovery cap

The recovery pass of `affected-backfill` (the 02:30 cron while package rows are pending) writes up to ti-api's
`AFFECTED_RECOVER_DAILY_CAP` a day. Unset, it is 600,000 (`packages/core/src/budget.ts`), the cap the main and
malicious passes keep. The three passes count each other's writes today, so together they never pass the largest cap.
ti-api stamps the cap into each recover request; a caller cannot set it.

To set it, put a whole number from 10,000 to 1,280,000 in the owner's gitignored `.env` and deploy that environment
(staging below; production only with the owner's approval):

```sh
TI_AFFECTED_RECOVER_DAILY_CAP_STAGING=1000000
TI_AFFECTED_RECOVER_DAILY_CAP=1000000
```

- Same rules as the first-load cap: digits only; a bad value falls back to 600,000 and logs `recover_cap_invalid`
  (without the value); remove the line and redeploy to go back to the default; set it through `.env`, not the
  dashboard.
- The maximum is the watchdog's 80% line. Whatever the cap, the pass also stops at
  `1,280,000 - the meter as it starts - the reserve`. ti-api sets the reserve from the normal writes of the 7 UTC days
  before (`normalWriteReserve`: the 95th percentile of `d1_writes - bulk_writes`, never under 200,000), so recovery
  and the day's feeds stay under the line together. It logs `recover_reserve` with each day's figure, and the job's
  `counts.json` has `steadyReserve`. A day from before control migration 0008 has `bulk_writes` NULL and counts
  whole, so the reserve errs high for the first 7 days after it is applied.
- Normal writes are never stopped, by the line or by the reserve. Recovery only waits: on a day the measured normal
  writes leave no room (for example while Ubuntu's 18 Dec republish runs), it sends nothing and the next 02:30 run
  tries again.
- It takes effect from the next recover job (the next 02:30 run).
