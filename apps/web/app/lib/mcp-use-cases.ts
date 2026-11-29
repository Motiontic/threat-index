// /docs/mcp/use-cases: the ways MTI's MCP server is useful, each with a prompt to try and the tools it uses.
// Tool names must be tools apps/mcp switches on (test/docs-all.test.tsx checks).

export interface UseCase {
  id: string;
  title: string;
  /** Who it is for and why, in one or two sentences. */
  why: string;
  /** A prompt to paste into the agent. */
  ask: string;
  tools: string[];
  /** A caveat or tip. */
  note?: string;
}

export interface UseCaseGroup {
  id: string;
  title: string;
  cases: UseCase[];
}

export const USE_CASE_GROUPS: readonly UseCaseGroup[] = [
  {
    id: 'coding',
    title: 'While you code',
    cases: [
      {
        id: 'before-install',
        title: 'Check a package before installing it',
        why: 'Catch a known malicious or exploited version before it reaches your machine, your lockfile or CI.',
        ask: 'Add a library to parse dates. Before installing it, check the exact version with MTI and tell me what you found.',
        tools: ['mti_check_packages'],
        note: 'In Claude Code, /mti:safe-install does this step by step.',
      },
      {
        id: 'lockfiles',
        title: 'Check every package in a project',
        why: 'Get one prioritised list of what to fix in a repository, across all of its lockfiles.',
        ask: 'Are we affected? Check the lockfiles in this project with MTI and list what to fix first.',
        tools: ['mti_check_packages'],
        note: 'In Claude Code, /mti:are-we-affected reads npm, Python, Go, Rust, Ruby, PHP, .NET, Java, Elixir, Dart and Swift lockfiles and CycloneDX or SPDX SBOMs.',
      },
      {
        id: 'pull-request',
        title: 'Review the packages a pull request changes',
        why: 'Check only what is new or upgraded in a change, before it is merged.',
        ask: 'Look at the lockfile changes on this branch compared with main, and check every added or upgraded package with MTI.',
        tools: ['mti_check_packages'],
      },
      {
        id: 'upgrade',
        title: 'Plan upgrades',
        why: 'Find the smallest upgrade that clears the findings, and check that version too.',
        ask: 'For each fix_now and fix_soon finding, give me the version MTI says fixes it, then check those versions with MTI as well.',
        tools: ['mti_check_packages'],
        note: 'Confirm the suggested release exists and is not brand new before you install it.',
      },
      {
        id: 'new-repo',
        title: 'Size up a repository you just cloned',
        why: 'Before you run install scripts from someone else’s code, see what its dependencies are known for.',
        ask: 'I just cloned this repository. Before I install anything, check its lockfiles with MTI.',
        tools: ['mti_check_packages'],
      },
    ],
  },
  {
    id: 'news',
    title: 'When something breaks in the news',
    cases: [
      {
        id: 'cve',
        title: 'Are we affected by a new CVE?',
        why: 'Go from a CVE ID in the news to whether your project uses an affected version, in one conversation.',
        ask: 'What is CVE-2021-44228, which package versions does it affect, and does this project use any of them?',
        tools: ['mti_get_entry', 'mti_check_packages'],
      },
      {
        id: 'malicious',
        title: 'A malicious package scare',
        why: 'When a package is reported as backdoored, check whether any of your projects pulled it in.',
        ask: 'Check this project’s lockfiles with MTI and tell me if any package is marked malicious.',
        tools: ['mti_check_packages', 'mti_search'],
        note: 'A malicious package is always fix_now: remove it and treat machines that installed it as exposed.',
      },
      {
        id: 'briefing',
        title: 'A short threat briefing',
        why: 'Start the day or a standup with what was most recently reported as exploited, without reading feeds.',
        ask: 'Using MTI, list the latest vulnerabilities newly reported as exploited in the wild, with the date and source of each.',
        tools: ['mti_latest_threats', 'mti_get_entry'],
      },
    ],
  },
  {
    id: 'watch',
    title: 'Keeping watch',
    cases: [
      {
        id: 'watch-deps',
        title: 'Watch your critical dependencies',
        why: 'Get an email when a package you rely on, and that MTI already tracks, gets a new problem, instead of finding out from a scan.',
        ask: 'Watch the five most important packages in this project with MTI.',
        tools: ['mti_watch_add', 'mti_watch_list'],
        note: 'MTI can watch a package once it has records for it. Alerts go to your account email if alerts are on (a daily digest by default); change that on your account page.',
      },
      {
        id: 'watch-cve',
        title: 'Follow one issue until it is fixed',
        why: 'Watch a single CVE or advisory and hear when it is exploited, an exploit or a fix appears, or its exploit prediction jumps.',
        ask: 'Watch CVE-2025-3248 with MTI and tell me what it says today.',
        tools: ['mti_watch_add', 'mti_get_entry'],
      },
    ],
  },
  {
    id: 'research',
    title: 'Research and risk',
    cases: [
      {
        id: 'vendor',
        title: 'Check a vendor before you sign',
        why: 'See a company’s public breach history while you review a supplier or a new tool.',
        ask: 'Has Okta had any data breaches? Use MTI and list them with dates and sources.',
        tools: ['mti_search_breaches'],
        note: 'MTI lists the breach notices its sources report; no result does not mean no breach.',
      },
      {
        id: 'ai-incidents',
        title: 'Learn from AI incidents',
        why: 'Find real incidents with AI systems and agents before you ship your own.',
        ask: 'Using MTI, find incidents where an AI coding agent leaked data or ran something it should not have.',
        tools: ['mti_search_incidents'],
      },
      {
        id: 'techniques',
        title: 'Understand an attack technique or weakness',
        why: 'Look up an ATT&CK, ATLAS, CWE or CAPEC entry while writing a detection or fixing a class of bug.',
        ask: 'Explain CWE-506 and ATT&CK T1195.002 using MTI, and how they relate to malicious packages.',
        tools: ['mti_get_technique', 'mti_search'],
      },
      {
        id: 'history',
        title: 'Look back over time',
        why: 'Pull a long history for a review or a report: a CVE’s timeline, a package’s advisories, recent additions to the exploited list.',
        ask: 'Using MTI’s deep query, list the CVEs added to the known-exploited list in the last 30 days.',
        tools: ['mti_deep_query'],
        note: 'This covers CISA’s KEV list. Deep queries run only as MCP tasks: interactive Claude Code supports them, and an agent without task support gets an error.',
      },
      {
        id: 'sources',
        title: 'Show where the data comes from',
        why: 'When you report a finding to a team or an auditor, name its sources and how fresh they are.',
        ask: 'Which sources does MTI use, and when did MTI last collect each one?',
        tools: ['mti_list_sources'],
      },
    ],
  },
  {
    id: 'team',
    title: 'For a team',
    cases: [
      {
        id: 'rule',
        title: 'Make checking the default',
        why: 'Put one line in CLAUDE.md or AGENTS.md so every teammate’s agent checks dependencies before adding them.',
        ask: 'Before adding or upgrading a dependency, check that exact version with MTI (mti_check_packages). If it comes back fix_now or fix_soon, stop and ask me before installing it.',
        tools: ['mti_check_packages'],
        note: 'This is an instruction to the agent, not a control: an agent can skip it.',
      },
    ],
  },
];
