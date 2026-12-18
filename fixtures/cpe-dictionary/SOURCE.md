# cpe-dictionary

- `api-page.json`: `https://services.nvd.nist.gov/rest/json/cpes/2.0?lastModStartDate=2026-12-16T00:00:00.000Z&lastModEndDate=2026-12-17T00:00:00.000Z&resultsPerPage=4&startIndex=0`,
  fetched 18 Dec 2026 (`totalResults` 1,388: the CPE names changed that day). Cut to the first 3 products (three
  `microsoft:.net_sdk` names that NIST deprecated for a `:-` update of the same version, which is not a rename);
  `resultsPerPage` set to 3 to match.
- `feed-chunk.json`: the same shape as one chunk of `https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz`
  (header of `nvdcpe-2.0-chunk-00001.json`, 18 Dec 2026). The products are real, taken from the first 3 MB of that
  chunk (fetched with a Range request) plus one `apache:ofbiz` name from
  `cpes/2.0?cpeMatchString=cpe:2.3:a:apache:ofbiz&resultsPerPage=3`. They cover: a product with no version (`-`),
  a title in two languages, two names of one hardware product, a rename to another product
  (`apache:open_for_business_project` → `apache:ofbiz`), and a title that does not carry its version
  (`adobe:dreamweaver:6.1`, "Adobe Dreamweaver MX"), which is skipped. `resultsPerPage` matches the products kept;
  `totalResults` is the real 1,899,978. Nothing is hand-written.
- Licence: NVD data is a US government work, public domain; NIST asks for the notice "This product uses the NVD API
  but is not endorsed or certified by the NVD." Source marked `on`.
