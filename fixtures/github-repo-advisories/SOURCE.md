# github-repo-advisories fixtures

Fetched on 18 Dec 2026 from the GitHub REST API with a token, read-only:
`GET https://api.github.com/repos/{owner}/{repo}/security-advisories?state=published&per_page=100`.

| File | Advisory | Repo | What it covers |
| --- | --- | --- | --- |
| `nginx-ui-commit-links.json` | GHSA-c2cq-7453-7xpj | 0xJacky/nginx-ui | No CVE; Go package; its commit links are short SHAs (dropped: only full SHAs are stored) |
| `frontmcp-pr-ref.json` | GHSA-xxvq-65p5-xcrf | agentfront/frontmcp | No CVE; npm package; names its fix as `agentfront/frontmcp#1665` |
| `with-cve.json` | GHSA-4vq3-cjpp-v7fg | superradcompany/microsandbox | Has a CVE id |

Each file is a one-element list, as the API sends a page. Trimmed: `author`, `publisher`, `credits`,
`credits_detailed`, `collaborating_users`, `collaborating_teams`, `submission`, `private_fork`, `cvss`, `cwes` and
`comments` were removed (people's accounts and fields the parser does not read). Nothing was written by hand.

Licence: each advisory is published by its repository's maintainers on GitHub. The source is `ask` (see
`DATA_LICENSES.md`).
