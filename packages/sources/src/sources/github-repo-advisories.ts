import { src } from '../define';
import { AGENT_TOOL_REPOS } from '../watchlists/agent-tools';

export default src(
  'github-repo-advisories',
  'GitHub repository security advisories',
  'Maintainer-published advisories of agent-tool repos, before GitHub reviews them',
  'repo-advisories',
  'daily',
  'ask',
  {
    credit: 'Source: GitHub repository security advisories (published by each repository)',
    parser: 'github-repo-advisory',
    // The owner's scope (18 Dec 2026): advisories published before 2024 are not needed.
    pull: { repoAdvisories: { repos: [...AGENT_TOOL_REPOS], since: '2024-01-01' } },
  },
);
