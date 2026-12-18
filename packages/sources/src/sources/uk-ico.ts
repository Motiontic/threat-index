import { src } from '../define';

// No parser, no pull. Checked 18 Dec 2026: every ico.org.uk path, robots.txt and the old CSV path included, answers
// 403 with a Cloudflare managed challenge to a plain client, and the ICO is not on data.gov.uk. We do not pass bot
// challenges. Options for the owner are in docs/plans/unbuilt-sources.md and fixtures/uk-ico/SOURCE.md.
export default src('uk-ico', 'UK ICO', 'UK incident statistics', 'heavy', 'quarterly', 'on', {
  heavy: true,
  credit: 'Source: UK ICO (Open Government Licence v3.0)',
});
