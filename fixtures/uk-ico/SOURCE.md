# uk-ico: no pull

Checked 18 Dec 2026. No parser, no pull, no fixture.

- `https://ico.org.uk/action-weve-taken/data-security-incident-trends/`, `https://cy.ico.org.uk/…`,
  `https://ico.org.uk/robots.txt`, `https://ico.org.uk/sitemap.xml` and the old CSV path
  `https://ico.org.uk/media/action-weve-taken/csvs/4025055/data-security-incident-trends-q4-2022.csv` all answer
  `403` with a Cloudflare managed challenge ("Just a moment…") to a plain client.
- data.gov.uk's `information-commissioners-office` organisation holds only an organogram dataset.
- Licence: Open Government Licence v3.0 (source marked `on`). The block is technical, not a licence question.
- Options (owner's decision): ask the ICO for a machine-readable URL or an allowed client; or add Our World in
  Data's copy (`https://ourworldindata.org/grapher/cyber-incidents-reported-uk.csv`, 30 rows, UK total cyber
  incidents per quarter from 2019-Q1, CC BY 4.0) as its own source; or leave it unbuilt. See
  `docs/plans/unbuilt-sources.md`.
