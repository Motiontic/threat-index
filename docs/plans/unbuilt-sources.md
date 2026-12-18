# Plan: the nine sources that show `not-built`

Dispatch task_e3e3b89897de. Base `main` `4302bfe`. Every number below was read from the live upstream on
**18 Dec 2026** with small requests (a HEAD, one API page of 2-3 items, a 3 MB range of a tarball, one CSV export).
Nothing was crawled. Where a number is an estimate, it says how it was made.

On staging these nine have a registry entry but no `pull`, so `source-health.ts` shows them `not-built`
("not built yet: the source has no pull config") and the collector never runs them.

## Summary and order

| #   | Source           | Licence | Upstream reachable by a bot?                                       | Fits pattern                  | Effort | Build now?                        |
| --- | ---------------- | ------- | ------------------------------------------------------------------ | ----------------------------- | ------ | --------------------------------- |
| 1   | `cpe-dictionary` | `on`    | Yes: NVD CPE API 2.0 and a daily 86 MB feed                        | `since` + a feed first load   | M-L    | **Yes** (this dispatch)           |
| 2   | `mit-ai-risk`    | `on`    | Yes: landing page names the Google Sheet; CSV export works         | `heavy` + a version-built URL | S-M    | **Yes** (this dispatch)           |
| 3   | `uk-ico`         | `on`    | **No**: every ico.org.uk path answers a Cloudflare challenge (403) | none today                    | -      | **No**: blocked, owner decision   |
| 4   | `oracle`         | `ask`   | Yes: quarterly CSAF JSON, 5.3 MB                                   | `heavy` + quarter-built URL   | S      | No: waits on written permission   |
| 5   | `state-ags`      | `ask`   | Mixed: 6 of 19 portals answered 200, 5 answered 403                | `page`, one source per state  | L      | No: waits on written permission   |
| 6   | `shadowserver`   | `ask`   | API needs a key + HMAC                                             | new auth kind                 | M      | No: waits on permission and a key |
| 7   | `cert-in`        | `ask`   | List page answers "Page Requested Currently Not available"         | `page`                        | S      | No: no list exists; permission    |
| 8   | `csis`           | `ask`   | Page answers 403 (bot challenge); data is a PDF                    | none                          | -      | No: no feed; permission           |
| 9   | `umd-cissm`      | `ask`   | Old database page 404; data on request only                        | none                          | -      | No: no feed; permission           |

**Recommended order:** CPE dictionary first (it is the only one that improves every CVE: it names the product
behind each CPE), then MIT AI Risk (small, clean, CC BY 4.0). UK ICO next only if the owner accepts one of the
options in its section. Of the `ask` sources, Oracle is the cheapest once permission arrives (the `csaf` parser
already reads its file), then the state AG portals one state at a time (Maine, Oregon, Iowa, Delaware first:
they answered 200).

---

## 1. `cpe-dictionary`: NVD CPE dictionary

**What it gives.** The official name of every product NVD uses in its CPE match criteria: 1,899,978 CPE names
(`totalResults`, CPE API, 18 Dec), each with an English title ("Apache Log4j 2.17.0") and, when NIST renamed a
product, `deprecatedBy` pointing at the new name. Folded to products (`cpe:<part>:<vendor>:<product>`), that is a
display name and a rename map for every vendor product a CVE's NVD configuration can name.

- **Buyers:** product pages and stack matching say "Apache Log4j", not `apache:log4j`; a stack item typed as the
  product name finds its CPE; renamed products (vendor buyouts, product renames) still match old CVEs.
- **Frontier labs:** a clean, versioned product vocabulary to normalise model-generated or CNA-written product
  names against.

**Upstream.**

| Item                 | Measured                                                                                                                                                                                                       |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| API                  | `https://services.nvd.nist.gov/rest/json/cpes/2.0`, `lastModStartDate`/`lastModEndDate`, `startIndex`, `resultsPerPage` (max 10,000), items at `products[].cpe`, id `cpe.cpeNameId`, total `totalResults`      |
| Change rate          | 1,388 CPE names changed between 16 Dec 00:00 and 17 Dec 00:00 UTC (one API call, `totalResults`)                                                                                                               |
| Full feed            | `https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz`: 86,082,931 bytes gzip, 924,934,898 bytes unpacked (`nvdcpe-2.0.meta`), rebuilt daily (last-modified 18 Dec 05:00 GMT), ETag sent                  |
| Feed layout          | a tar of `nvdcpe-2.0-chunks/nvdcpe-2.0-chunk-000NN.json`, each about 52 MB, each an API-shaped document (`resultsPerPage` 139,954, `products[]`)                                                               |
| Distinct products    | **estimate** ~230,000: the first 66,455 names of chunk 1 fold to 8,155 products (8.1 names each); 1.9 M / 8.1. The real count comes from the first load's log                                                  |
| Title → product name | 52,644 of 57,984 sampled English titles (91%) end in the CPE's version (or the version is `-`/`*`), so stripping it gives the product name; the rest ("Adobe Dreamweaver MX" for 6.1) are skipped, not guessed |

**Auth.** None needed. The NVD key (`NVD_API_KEY`, credential `nvd`) raises the rate from 5 to 50 requests per
30 s; the source uses it when present, like `nvd`.

**Licence.** `on`. NVD data is a US government work (public domain). NIST asks that products using the API show
"This product uses the NVD API but is not endorsed or certified by the NVD." (`NVD_NOTICE`, already the credit).

**Robots/ToS.** NVD's API terms ask for the key for heavy use and for no more than the published rate; the
existing `rateLimit: { perMinute: 8 }` used by `nvd` applies. The feed is a static file on the NVD site.

**Pattern.** `since` for the steady state (about 1,400 names a day is 35 Worker steps of 40, inside one daily
run). The first load cannot go through Worker steps (1.9 M names is 47,500 steps), so the `since` block gets an
optional `firstLoad.url`: with no cursor, the pattern hands the feed to the `first-load` job instead of the API
URL, and the cursor starts a day back so changes made after the feed was built are read again. The job needs one
new input shape, `tar-json` (stream the tar.gz, parse each `.json` entry as one document); the existing archive
reader skips entries over 10 MiB and the chunks are 52 MB.

**Where it lands.** Nothing writes the `tools` tables yet (the "product data" change of `tools-seams` is not
built), and writing 230,000 `tools` rows would make a page for every product with no vulnerabilities. So the
dictionary gets its own table, `cpe_products` in ti_advisories (key `cpe:<part>:<vendor>:<product>`, the
`tool_names` name-key spelling), with the product name, the raw vendor and product, a rename target and the
CPE's `lastModified`. The product-data change reads it for display names and renames. Size: about 230,000 rows
on the first load (inside `FIRST_LOAD_DAILY_CAP`, 1,000,000), about 1,400 upserts a day after.

**Effort.** M-L: a record type, a linker mapping, a migration and schema mirror, the parser, the source wiring,
the `tar-json` job shape, tests.

**Risks.** The derived name is the latest-modified version's title with the version removed, so a title NIST
writes oddly is shown oddly (91% clean in the sample). Version-level deprecations (`:-` → `:-:*`) are not renames
and are ignored; only a `deprecatedBy` that changes vendor or product is kept. Each 52 MB chunk is parsed whole in
the E2B job (well inside its 3 GB heap); a chunk that fails to parse fails the whole job, so a partial dictionary
never loads.

## 2. `mit-ai-risk`: MIT AI Risk Repository

**What it gives.** MIT's AI risk taxonomy and database: 7 domains and 24 subdomains (Domain Taxonomy tab), and
the AI Risk Database v5, risk statements from 70+ published frameworks, each tagged with a domain, subdomain and
causal entity/intent/timing.

- **Buyers:** a standard vocabulary to tag AI incidents (AIID, AIAAIC, AVID) by risk domain.
- **Frontier labs:** the most cited public AI-risk taxonomy, as structured records with stable ids.

**Upstream.**

| Item         | Measured                                                                                                                                                                                                                                                                                                                             |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Landing page | `https://airisk.mit.edu/risks` (200, 48 KB). It links the current Google Sheet; `llms.txt` says this page is where the current sheet is found                                                                                                                                                                                        |
| Sheet        | `1aWEXkzjCZhUZMy5OdPDs-cfyDWcrDHdOpw8vf3ghJro` today. **It changes per release**: on 24 Nov it was `15LeHcpe…` (V4); now V5, "Updated: 17 December 2026"                                                                                                                                                                             |
| Database tab | "AI Risk Database v5", `gid=962737254`: CSV export 2,838,672 bytes, 6,406 lines; header on line 3: `entry_id, parent_entry_id, entry_type, name, is_leaf, is_risk, document_title, document_ref, document_id, description, …, causal_entity, causal_intent, causal_timing, domain_code, domain_name, subdomain_code, subdomain_name` |
| Rows         | `entry_type` is `document`, `risk` or `evidence`; only `risk` rows (with `is_risk` TRUE) become records                                                                                                                                                                                                                              |
| Update rate  | a release every few months (V4 Dec 2025 → V5 Dec 2026, with smaller edits between)                                                                                                                                                                                                                                                   |

**Auth.** None. **Licence.** `on`: CC BY 4.0 ("This work is licensed under CC BY 4.0" in the sheet, and in
`llms.txt`: "Data from the MIT AI Risk Initiative is licensed under CC BY 4.0 unless a specific page states
otherwise"). Credit: "Source: MIT AI Risk Repository (CC BY 4.0)". **Robots/ToS.** `airisk.mit.edu/robots.txt`
lists sitemaps only. The sheet export is Google's public export of a link-shared sheet; one request a month.

**Pattern.** `heavy`, monthly. The `version` block reads the landing page and captures the sheet id, so a new
release is a new version. The download URL is built from that id (a `{version}` placeholder in `pull.heavy.url`,
a small pattern change). The E2B job downloads the CSV and parses it once (`file` shape).

**Where it lands.** `techniques` (ti_world), as a new framework `airisk`: domains `AIR-D6`, subdomains `AIR-6.5`
(parent the domain), risks `AIR-01.01.00` (parent the subdomain, summary the description). No migration
(`framework` has no CHECK list).

**Effort.** S-M. **Risks.** The database tab's `gid` is fixed in the URL; a release that recreates the tab
changes it. Then the export is another tab, the parser finds no `entry_id` header and the run fails (`failing`
on /sources), which is the honest outcome; the fix is a one-line config change. Edits inside a release (same
sheet id) are not seen until the next release.

## 3. `uk-ico`: UK ICO data security incident trends

**What it gives.** Quarterly counts of personal-data breaches reported to the ICO, by sector and incident type
(the "data security incident trends" dashboard). UK breach base rates for buyers; little for labs.

**Upstream.** `https://ico.org.uk/action-weve-taken/data-security-incident-trends/` answers **403 with a
Cloudflare managed challenge** ("Just a moment…") to a plain client. So do `cy.ico.org.uk`, `robots.txt`,
`sitemap.xml` and the old CSV path `/media/action-weve-taken/csvs/4025055/data-security-incident-trends-q4-2022.csv`.
The ICO is not on data.gov.uk (its CKAN organisation holds only an organogram).

**Licence.** `on`: Open Government Licence v3.0 (ico.org.uk content). **ToS.** Passing a bot challenge would
mean defeating an access control; we will not.

**Options for the owner** (none built):

1. Ask the ICO for a machine-readable URL or an allow-listed client (they publish under OGL; this is a
   technical ask, not a licence ask).
2. Use Our World in Data's copy: `https://ourworldindata.org/grapher/cyber-incidents-reported-uk.csv` (200,
   1,008 bytes, 30 rows: UK total cyber incidents per quarter, 2019-Q1 on, cited "Information Commissioner's
   Office (2026)"). It is one national series, not the sector breakdown, and it is a different source (OWID,
   CC BY 4.0) that would need its own registry entry.
3. Leave it `not-built` and say why on /sources.

There is also no record type for aggregate statistics (`NoticeRecord` is one notice per organisation), so any
option needs a small model decision too.

## 4. `oracle` (`ask`)

Quarterly Critical Patch Update CSAF: `https://www.oracle.com/docs/tech/security-alerts/cpu<mon><yyyy>csaf.json`
(301 to `/a/tech/docs/…`). `cpuoct2026csaf.json` is 5,269,330 bytes (sent whole; Range is ignored),
`cpujul2026csaf.json` 200, `cpujan2027csaf.json` 404 (not out yet). Four releases a year (Jan, Apr, Jul, Oct, third
Tuesday). Gives Oracle product/version status per CVE, which NVD often lags. Document text: "Copyright © Oracle.
All rights reserved." Oracle's `robots.txt` disallows only `/a/ocom/docs/gated/` and pricing. Pattern: `heavy`
with a URL built from the quarter (same `{version}` idea as MIT) and the existing `csaf` parser; over the 5 MB
Worker limit, so E2B. Effort S after permission. Needs written permission because the file is "All rights
reserved".

## 5. `state-ags` (`ask`)

About 19 state AG breach-notice portals. Probed 19 URLs once: 200 for Maine, Oregon, Iowa, Delaware,
Washington (already `wa-ag`), the Texas report page on `oag.my.site.com`; 403 for New Hampshire, Maryland,
Massachusetts, Montana, Hawaii; 404 for Vermont, DC and the old Texas path (moved); no answer within 20 s for
Indiana, Wisconsin, North Dakota, New York and Rhode Island. Each portal is its own HTML table (or PDF list), so
it is one `page` config and one small parser per state, each a separate registry source (like `ca-ag`, `wa-ag`).
Gives breach notices with counts and dates per state (buyers: breach history per company). Effort L in total,
S per state. Terms differ by state; most publish public records without a licence, hence `ask`.

## 6. `shadowserver` (`ask`)

`transform.shadowserver.org/api2/` answers 401 without a key and a per-request HMAC (checked 24 Nov; unchanged).
The public dashboard (`dashboard.shadowserver.org`, 200) has no documented bulk download. Gives exposure counts
per vulnerability/country (buyers: how exposed a CVE is in the wild). Needs a Shadowserver API key from them, a new
`CredentialName` with HMAC signing, and their written terms. Effort M.

## 7. `cert-in` (`ask`)

`https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01` answers 200 with the title "Page Requested
Currently Not available" (18 Dec, as on 24 Nov). `RSS.jsp` returns the home page HTML, not a feed. No list to
read; nothing to build until CERT-In publishes one and gives terms.

## 8. `csis` (`ask`)

The significant-cyber-incidents page answers 403 (a bot challenge) and the list itself is a PDF timeline. No
machine-readable feed; the PDF would need a hand-maintained parser. Not worth building without permission and a
feed.

## 9. `umd-cissm` (`ask`)

`cissm.umd.edu/cyber-events-database` answers 404; `gpi.umd.edu/cissm` (200) links only `/events`. The cyber events
database was a dashboard with downloads on request. Nothing public to read.

---

## What this dispatch builds

1. `cpe-dictionary`: parser, `since` pull with `firstLoad`, `cpe_products` table, `tar-json` first-load shape, tests
   and fixtures from the live API and feed.
2. `mit-ai-risk`: parser, `heavy` pull with a version-built URL, `airisk` framework, tests and a trimmed real
   fixture.
3. `uk-ico`: stays `not-built`; its stub comment and fixture `SOURCE.md` say why (the challenge), with the options
   above.

No `ask` source is built. They wait on written permission.
