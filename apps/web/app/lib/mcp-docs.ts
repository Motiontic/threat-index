// Content of /docs/mcp: how to use MTI from a coding agent. Static text; the facts come from apps/mcp and
// apps/api (test/docs-mcp.test.tsx checks the tool list against the tools apps/mcp switches on).

export type McpToolDoc = {
  name: string;
  does: string;
  scope: 'mti:read' | 'mti:watch';
  /** Set for a tool whose file says `feature: 'tools'`: listed only when the web `TOOLS_ENABLED` is "1". */
  feature?: 'tools';
};

/** The tools the MCP server serves, in its own order (apps/mcp/src/tools/index.ts). */
export const MCP_TOOLS: readonly McpToolDoc[] = [
  {
    name: 'mti_check_packages',
    does: 'Checks package versions (ecosystem, name and version). Up to 1,000 per call; up to 20,000 run as one MCP task in clients that support tasks.',
    scope: 'mti:read',
  },
  { name: 'mti_get_entry', does: 'One CVE, GHSA, OSV, MAL or EUVD record.', scope: 'mti:read' },
  { name: 'mti_search', does: 'Text search over vulnerabilities and malicious packages.', scope: 'mti:read' },
  { name: 'mti_latest_threats', does: 'The newest items in one category.', scope: 'mti:read' },
  { name: 'mti_search_breaches', does: 'Breaches by company.', scope: 'mti:read' },
  { name: 'mti_search_incidents', does: 'AI incidents and cyber operations.', scope: 'mti:read' },
  { name: 'mti_get_technique', does: 'One ATT&CK, ATLAS, CWE or CAPEC entry.', scope: 'mti:read' },
  { name: 'mti_list_sources', does: 'Where the data comes from and how fresh it is.', scope: 'mti:read' },
  {
    name: 'mti_watch_add',
    does: 'Watches one package or one record. If email alerts are on (a daily digest by default), new problems are emailed to your account address.',
    scope: 'mti:watch',
  },
  { name: 'mti_watch_remove', does: 'Stops watching one.', scope: 'mti:watch' },
  { name: 'mti_watch_list', does: 'What you are watching.', scope: 'mti:read' },
  {
    name: 'mti_deep_query',
    does: 'A long history query: CVE history, package advisories, EPSS history, company breaches, KEV additions. Runs only as an MCP task.',
    scope: 'mti:read',
  },
  {
    name: 'mti_find_fixes',
    does: 'The commits that fixed known vulnerabilities, from OSV and GitHub Advisory records, by date, ecosystem, confidence or ID.',
    scope: 'mti:read',
  },
];

/** The tools the docs page lists: those behind the software switch only when it is on. */
export function docTools(tools: readonly McpToolDoc[], toolsEnabled: boolean): McpToolDoc[] {
  return tools.filter((t) => t.feature !== 'tools' || toolsEnabled);
}

export const PRIORITIES: readonly { name: string; means: string }[] = [
  { name: 'fix_now', means: 'Exploited in the wild, used by ransomware, or a malicious package.' },
  { name: 'fix_soon', means: 'A public exploit or proof of concept, or an EPSS score of 0.1 or more.' },
  {
    name: 'plan',
    means: 'A CVSS score of 7.0 or more, or a high or critical rating where there is no score.',
  },
  {
    name: 'note',
    means:
      'Everything else. A CVE that cve.org has rejected is ranked note, unless it is exploited in the wild, used by ransomware or malicious.',
  },
];

/** The ecosystem names mti_check_packages accepts by name. Debian and Ubuntu need a release, so only a purl works. */
export const ECOSYSTEMS: readonly string[] = [
  'npm',
  'PyPI',
  'Go',
  'Maven',
  'crates.io',
  'RubyGems',
  'NuGet',
  'Packagist',
  'Hex',
  'Pub',
  'SwiftURL',
  'GitHub Actions',
  'Alpine',
  'Red Hat',
];

/** A line for a project's CLAUDE.md or AGENTS.md. */
export const AGENT_RULE =
  'Before adding or upgrading a dependency, check that exact version with MTI (mti_check_packages). If it comes back fix_now or fix_soon, stop and ask me before installing it.';

/** The `claude mcp add` command for this site's MCP address; `user` scope adds it for every project. */
export function addCommand(origin: string, scope?: 'user'): string {
  const flags = scope ? `--transport http --scope ${scope}` : '--transport http';
  return `claude mcp add ${flags} mti ${new URL('/mcp', origin).toString()}`;
}
