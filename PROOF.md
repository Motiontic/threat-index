# PROOF: AI risks and Products pages

Shows two sources that were stored but not shown: `mit-ai-risk` at `/techniques?framework=airisk`, and
`cpe-dictionary` at `/products` (new `GET /v1/products`). Both lose `storedOnly`. See `SPEC.md`.

## Testing

- `pnpm lint`, `pnpm typecheck`, the unit tests (2,434 passed, 5 skipped) and the web build pass in this worktree.
  New tests:
  `apps/web/test/airisk-products.test.tsx` and changed cases in `sources-ai-events.test.ts` and `world.test.tsx`.
- **Not run before this PR:** the worker tests, including the new cases in `apps/api/test/world.workers.test.ts` for
  both routes. They need Witness.
- **Not checked:** the pages have not been opened in a browser, and there has been no independent review.
- Row counts come from read-only production queries on 29 Dec 2026. A `LIKE` search there read all 154,511
  `cpe_products` rows in 37 ms.

## Risk

- **Sensitive paths:** `packages/sources/src/sources/{mit-ai-risk,cpe-dictionary}.ts` change (only `storedOnly` is
  removed). Licences and credits are untouched. A human should review them.
- **D1 reads:** each uncached product search scans the whole table (about 155,000 rows read). The 5-minute cache and
  the `/v1/*` rate limiter are the only bounds.
- **Reach:** a list stops at 1,000 rows, so most products, and some of the 193 AI risks with no subdomain, can only be
  found by search.
- **Deploy order:** deploy ti-api before ti-web; the new pages need the new API.
- The MCP server has its own ID pattern, so `mti_get_technique` still refuses `AIR-…` IDs.

## How to revert

Revert the merge commit and redeploy ti-api and ti-web. No migration or stored data changes.
