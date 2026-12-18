import { describe, expect, it } from 'vitest';
import { withRepoAdvisoryCredit } from '../src/lib/credits';

// protects=#99 review: a repository advisory is credited to the repository that published it; fails_when=the credit
// is the bare source name, or names a repo from a URL that is not a GitHub repository advisory.
describe('withRepoAdvisoryCredit', () => {
  const credits = [
    { sourceId: 'github-repo-advisories', name: 'GitHub repository security advisories', text: 'Source: x' },
    { sourceId: 'nvd', name: 'NVD', text: 'nvd' },
  ];
  const url = (repo: string, id: string) => `https://github.com/${repo}/security/advisories/${id}`;

  it('names each publishing repo once, with the first advisory link', () => {
    const out = withRepoAdvisoryCredit(credits, [
      url('agentfront/frontmcp', 'GHSA-xxvq-65p5-xcrf'),
      url('agentfront/frontmcp', 'GHSA-2345-cfgh-2345'),
      url('0xJacky/nginx-ui', 'GHSA-c2cq-7453-7xpj'),
    ]);
    expect(out[0]).toEqual({
      sourceId: 'github-repo-advisories',
      name: 'GitHub repository security advisories',
      text: 'Source: GitHub security advisory published by the repositories agentfront/frontmcp, 0xJacky/nginx-ui',
      url: url('agentfront/frontmcp', 'GHSA-xxvq-65p5-xcrf'),
    });
    expect(out[1]).toBe(credits[1]);
  });

  it('one repo reads in the singular', () => {
    expect(
      withRepoAdvisoryCredit(credits, [url('agentfront/frontmcp', 'GHSA-xxvq-65p5-xcrf')])[0]?.text,
    ).toBe('Source: GitHub security advisory published by the repository agentfront/frontmcp');
  });

  it('leaves the credits as they are when no URL is a repository advisory', () => {
    expect(withRepoAdvisoryCredit(credits, [null, 'https://github.com/advisories/GHSA-xxvq-65p5-xcrf'])).toBe(
      credits,
    );
  });
});
