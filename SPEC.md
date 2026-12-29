# SPEC: show AI risks and product names on the site

## Problem

Two sources sync but no page shows them, so `/v1/sources` reports them as `stored`: `mit-ai-risk` (3,438 `airisk`
rows in `techniques`) and `cpe-dictionary` (154,511 rows in `cpe_products`). The owner asked for both on the site.

## Behaviour

1. `GET /v1/techniques?framework=airisk` lists AI risks: domains, then subdomains, then risks. Without a `framework`
   the list is unchanged and has no AI risks.
2. `GET /v1/techniques/AIR-…` returns one, with its parent and children. The children cap goes from 200 to 500,
   because the largest subdomain has 348.
3. `GET /v1/products?q=&page=` lists CPE names, 25 a page. Renamed products are left out. An exact product name sorts
   first, then an exact vendor. A hidden source returns an empty list.
4. The web adds "AI risks" and "Products" to the More menu. AI risk pages have their own wording and no empty "Linked
   vulnerabilities" panel. Each product links to an MTI search for its name. There are no per-product pages.
5. Both sources lose `storedOnly`, so a synced run counts as live.

## Acceptance

- The default techniques list and its pages are unchanged.
- `/products` states that a listed product may have no known vulnerabilities, and carries the NVD notice.
- No migration, no new write, no change to the MCP tools' own code.

## Out of scope

Paging past 1,000 rows in a list, AI risks in the homepage count or main search, and the software registry (`/tools`).
