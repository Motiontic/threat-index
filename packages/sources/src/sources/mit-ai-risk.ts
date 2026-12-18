import { src } from '../define';

// The data is a Google Sheet whose id changes with each release, so the version is the sheet id read from the
// landing page (airisk.mit.edu/risks, which links the current sheet) and the download URL is built from it. The
// tab is "AI Risk Database v5" (gid 962737254, V5 of 17 Dec 2026); a release that recreates the tab exports
// another tab, the parser finds no header and the run fails, so /sources shows it. See
// fixtures/mit-ai-risk/SOURCE.md and docs/plans/unbuilt-sources.md.
export default src('mit-ai-risk', 'MIT AI Risk Repository', 'AI risk categories', 'heavy', 'monthly', 'on', {
  heavy: true,
  credit: 'Source: MIT AI Risk Repository (CC BY 4.0)',
  storedOnly: 'AI risk categories are stored as airisk techniques; no page shows that framework yet',
  parser: 'mit-ai-risk',
  pull: {
    heavy: {
      url: 'https://docs.google.com/spreadsheets/d/{version}/export?format=csv&gid=962737254',
      // The first sheet link sits at byte 3,746 of the 48 KB page (18 Dec 2026).
      version: {
        url: 'https://airisk.mit.edu/risks',
        pattern: 'docs\\.google\\.com/spreadsheets/d/([A-Za-z0-9_-]{20,80})',
        bytes: 65_536,
      },
    },
  },
});
