# github-guard-host: a GitHub 403/429 stops only the host that answered; raw-file requests carry the token

Spec written 2026-12-17 against `main` at `1caa4a7`. Loop: `github-guard-host`, branch `feat/github-guard-host`.
The owner approved this change on 17 Dec 2026, after the broken-feeds investigation (PR #87, root cause R6).

## Problem

PR #80's guard (`packages/core/src/github-budget.ts`) keeps one stop row (`github_stop`, `CHECK (id = 1)`). A 403
or 429 from any GitHub host stops every GitHub request until the next UTC midnight. Raw-file downloads
(`raw.githubusercontent.com`) go out without the token, from Cloudflare's shared egress, so they hit the
unauthenticated per-IP limit. On staging, one 429 at 00:00:26 on 17 Dec stopped every git source for the day,
while the API token still had 4,975 of 5,000 requests left. The stored reason ("status 429") did not say which
host answered.

## Changes

1. **Token on raw files.** `packages/patterns/src/git.ts` sends the GitHub credential on
   `raw.githubusercontent.com` file downloads as well as on `api.github.com`.
   - `http.ts` still sends a credential only to the request's own origin and drops it on a cross-origin
     redirect. No other host receives it.
   - Raw downloads then count against the token's limit instead of the shared IP's.
2. **Stops are per host.**
   - New table `github_host_stop (host PRIMARY KEY, until, reason, at)` in migration
     `packages/db/migrations/control/0004_github_host_stop.sql`.
   - `reserveGithub(db, now, host)` refuses only while that host has an active stop.
   - `recordGithubResponse(…, host)` stops only that host, and the reason names it
     ("status 429 from raw.githubusercontent.com").
   - The per-process stop in `http.ts` is a per-host map.
   - The hourly cap goes from 1,000 to 4,000 requests (owner decision, 17 Dec 2026), still one total across
     all hosts.
   - The low-remaining stop (`X-RateLimit-Remaining` below 20%) stays and stops every GitHub host (key `*`),
     because the token now goes to raw too.
   - `github_stop` is no longer read or written. It stays in place so that reverting the code still works.
3. **Ops.** `githubUsage` returns every active host stop (`stops`). `stop` is kept as the one that ends last, so
   /ops and the watchdog keep working, and they list each host.

## Out of scope

- The E2B jobs' downloads: they run outside the guard and carry no token.
- Changing the in-flight limit or the midnight rule.

## Acceptance

- Unit tests:
  - A 429 from `raw.githubusercontent.com` stops raw, while `api.github.com` still reserves and sends.
  - The token is sent to `api.github.com` and `raw.githubusercontent.com` and to no other host, including
    redirects.
  - The reason names the host.
- Replay: today's staging stop, replayed through the new guard, leaves the API host open.
- Count from staging `ti_control`: runs refused with `github-budget` since PR #80 reached staging.
- `pnpm build` and `make ci` (in a sandbox) pass, apart from failures that also fail on `main`.
