# SPEC: a per-environment first-load write cap

Dispatch task_7e9bd1d2cea2. The daily D1 first-load write cap (1,000,000) was hardcoded in
`packages/core/src/budget.ts` (`reserveWrites`). Make it a per-environment setting.

- The setting is ti-loader's `FIRST_LOAD_DAILY_CAP` wrangler var (the repo sets per-environment flags as vars;
  the `SETTINGS` KV holds per-source overrides and is not bound to ti-loader). ti-loader is the only caller
  that reserves first-load writes.
- Unset or empty: 1,000,000. Production sets nothing, so production behaviour does not change.
- Staging takes it from the optional `${TI_FIRST_LOAD_DAILY_CAP_STAGING?}` placeholder; unset, the var is dropped.
- Valid values: digits only, 10,000 to 50,000,000. Anything else fails closed to 1,000,000 and logs
  `first_load_cap_invalid` without the value.
- Read once per queue invocation and passed down; never re-read per message.
- The meter is never reset or edited. The cap only moves the line first-load stops at; steady writes are counted
  and never stopped, as before.
- `docs/deploy.md` says how to set it for staging.
