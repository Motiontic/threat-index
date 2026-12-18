# PROOF: a per-environment first-load write cap

Spec: `SPEC.md`. Dispatch task_7e9bd1d2cea2.

## What changed

- `packages/core/src/budget.ts`: `parseFirstLoadCap(raw)` (unset or empty → 1,000,000; bad → 1,000,000 flagged
  `invalid`); `reserveWrites` and `budgetUsage` take an optional `firstLoadCap` that defaults to
  `FIRST_LOAD_DAILY_CAP`. The SQL is unchanged except that the bound cap is the parameter.
- `packages/db/src/write.ts`: `writeRows` passes an optional `firstLoadCap` through.
- `apps/loader/src/consume.ts`: reads `env.FIRST_LOAD_DAILY_CAP` once per invocation and passes it to every chunk.
- `apps/loader/wrangler.jsonc`: production sets nothing; staging gets `"${TI_FIRST_LOAD_DAILY_CAP_STAGING?}"`.
- `docs/deploy.md`: how to set it for staging.

## Testing

- `pnpm build` (Biome, tsc, pure unit tests): 194 files, 2338 tests passed, 5 skipped.
  - `packages/core/src/budget.test.ts`: parse cases (unset, empty, in range, bounds, sign, spaces, separators,
    exponent, hex, leading zero, out of range, non-strings) and a configured cap's argument checks.
  - `test/wrangler-config.test.ts`: production never gets the var even when the env holds one; staging drops it
    when unset and fills it when set.
- Workers tests (run by Witness `make ci`, not on a laptop):
  - `packages/db/test/budget.workers.test.ts`: a lower cap stops first-load at it with the meter exact and steady
    still passing; a higher cap passes the default on the same meter; `budgetUsage` reports the given cap.
  - `apps/loader/test/consume.workers.test.ts`: a lower var defers a chunk the default would load; a higher var
    loads a chunk the default would defer (counted once); a bad var fails closed to 1,000,000 and logs without the
    value; the var is read once per invocation.
  - Existing budget, write and loader tests are unchanged and still hold the default at 1,000,000.

## Risk

Low. With the var unset (production) every call path uses 1,000,000 exactly as before. The budget meter is
touched only by the same statements as before. A bad staging value cannot raise or remove the cap: it falls
back to 1,000,000. A staging cap above 1,280,000 can trigger the watchdog's 80%-of-1,600,000 warning (documented).
Flag for a human reviewer: `packages/core/src/budget.ts` is the D1 write budget.

## How to revert

Revert the merge commit. If staging had `TI_FIRST_LOAD_DAILY_CAP_STAGING` set, remove it from `.env` and
redeploy staging; nothing in D1 needs undoing.
