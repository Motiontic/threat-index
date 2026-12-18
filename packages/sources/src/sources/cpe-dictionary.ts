import { NVD_NOTICE } from '@ti/core/licence';
import { src } from '../define';

// Steady state: the CPE API's "modified since" window, about 1,400 CPE names a day (16 Dec 2026), 40 a step. The
// first load is the daily feed (nvdcpe-2.0.tar.gz: 86 MB, 1,899,978 names in 14 JSON chunks of ~52 MB on 18 Dec 2026),
// handed to the `first-load` job (the `tar-json` input shape), because paging 1.9 M names from the API would take
// 47,500 steps. See docs/plans/unbuilt-sources.md.
export default src('cpe-dictionary', 'CPE dictionary', 'Product names', 'since', 'daily', 'on', {
  credit: NVD_NOTICE,
  parser: 'cpe-dictionary',
  // 5 requests per 30 s without a key; the key (`NVD_API_KEY`) is optional.
  rateLimit: { perMinute: 8 },
  pull: {
    since: {
      url: 'https://services.nvd.nist.gov/rest/json/cpes/2.0',
      startParam: 'lastModStartDate',
      endParam: 'lastModEndDate',
      offsetParam: 'startIndex',
      limitParam: 'resultsPerPage',
      itemsPath: 'products',
      idPath: 'cpe.cpeNameId',
      totalPath: 'totalResults',
      maxWindowDays: 120,
      firstLoad: { url: 'https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz' },
      auth: { header: 'apiKey', credential: 'nvd' },
    },
  },
});
