# mit-ai-risk

- `ai-risk-database-v5.csv`: the "AI Risk Database v5" tab of sheet `1aWEXkzjCZhUZMy5OdPDs-cfyDWcrDHdOpw8vf3ghJro`
  (`https://docs.google.com/spreadsheets/d/<id>/export?format=csv&gid=962737254`), fetched 18 Dec 2026, sheet
  "Updated: 17 December 2026". The full export is 2,838,672 bytes: 6,403 rows after the header (3,400 `risk`, 777
  `group`, 127 `document`, 2,099 `evidence`). Kept: the three note lines and the header as published, and 12 rows
  picked to cover a document, a group, an evidence row, risks in domains 1, 2, 4, 6 and 7, a `4.X` ("not elsewhere
  classified") subdomain, two `X.1` ("not coded") risks, a four-part id (`78.01.01.01`) and risks with no
  description. Cut: `description` to 600 characters, `evidence_text` and `evidence_quote` to 200. Nothing is
  hand-written. `document_ref` values are citation keys of published papers.
- `risks-page.html`: the first 3,823 bytes of `https://airisk.mit.edu/risks` (the landing page that links the current
  sheet), fetched 18 Dec 2026, cut right after the first sheet link.
- Licence: CC BY 4.0 (the sheet's header line, and `https://airisk.mit.edu/llms.txt`: "Data from the MIT AI Risk
  Initiative is licensed under CC BY 4.0 unless a specific page states otherwise"). Source marked `on`.
- The sheet id changes per release (V4, 3 Dec 2025, was `15LeHcpeuZC9txkvcaMoh3sUhkMvdMMry69xxXL46DT0`), which is why
  the pull reads it from the landing page.
