import { describe, expect, it } from 'vitest';
import {
  linkMentions,
  MAX_TEXT_PRS,
  MAX_TEXT_URLS,
  namesOwnCommit,
  ownRepoPrs,
  textUrls,
} from './advisory-text';

describe('advisory text links', () => {
  it('textUrls: in order, no trailing punctuation, no duplicates', () => {
    expect(textUrls('See https://a.test/x. And (https://b.test/y), https://a.test/x!')).toEqual([
      'https://a.test/x',
      'https://b.test/y',
    ]);
  });

  it('ownRepoPrs: full URLs, owner/repo#N and bare #N in the own repo only', () => {
    const text =
      'Fix: https://github.com/Own/Tool/pull/12, own/tool#13, #14. Not https://github.com/other/x/pull/15, other/x#16, page#17, &#18;, or https://github.com/own/tool/pull/19/commits/abc.';
    expect(ownRepoPrs(text, 'own/tool')).toEqual([12, 13, 14]);
    expect(ownRepoPrs(text, 'not a repo')).toEqual([]);
  });

  it('namesOwnCommit: a full-SHA commit link into the own repo, any case', () => {
    const sha = 'a'.repeat(40);
    expect(namesOwnCommit([`https://github.com/OWN/tool/commit/${sha}`], 'own/tool')).toBe(true);
    expect(namesOwnCommit([`https://github.com/own/tool/commit/${sha.slice(0, 10)}`], 'own/tool')).toBe(
      false,
    );
    expect(namesOwnCommit([`https://github.com/other/tool/commit/${sha}`], 'own/tool')).toBe(false);
  });

  it('linkMentions: the role each sentence gives a link (evidence repo-advisory-fix-precision)', () => {
    // protects=fix commits served at medium; fails_when=a PR named as the origin, the context or another advisory's
    // fix, or a bare #N that is a list number, a stack frame or an anchor, is read as the fix.
    const role = (text: string, self: string[] = []) =>
      Object.fromEntries(linkMentions(text, 'own/tool', new Set(self)).map((m) => [m.pr ?? m.url, m.role]));
    expect(role('Fixed in 4.1.0 (#5457) and 3.4.9 (#5765).')).toEqual({ 5457: 'fix', 5765: 'fix' });
    expect(role('Fix: own/tool#1665. Patched by https://github.com/own/tool/pull/9.')).toEqual({
      1665: 'fix',
      9: 'fix',
      'https://github.com/own/tool/pull/9': 'fix',
    });
    // Bare #N with no fix wording is not a PR at all.
    expect(
      role('Lookup #1 resolves to a public IP. The CORS bug enables attack vector #1. See [1](#3-0).'),
    ).toEqual({});
    expect(role('Stack trace:\n#0 [internal function]\n#1 /tmp/poc.php(69): invoke()')).toEqual({});
    // Origin, context, earlier or another advisory's fix: context, whatever else the sentence says.
    expect(
      role('Affected with MCP enabled (introduced in PR #1977, the change that added MCP support).'),
    ).toEqual({
      1977: 'context',
    });
    expect(
      role('The route had no authentication until commit 3fed9fe1b5 ("fix: add auth", #10977).'),
    ).toEqual({
      10977: 'context',
    });
    expect(role('The fix for GHSA-c9xm-49cp-xcr9 (#935) closed one path.', ['GHSA-5P52-Q7PQ-9FQ2'])).toEqual({
      935: 'context',
    });
    expect(role('This advisory GHSA-5p52-q7pq-9fq2 is fixed in #940.', ['GHSA-5P52-Q7PQ-9FQ2'])).toEqual({
      940: 'fix',
    });
    expect(role('### Root Cause\n\nPR `#5417` (`639a8d3327`) added the preview.')).toEqual({
      5417: 'context',
    });
    // A PR named once as context stays context where another sentence calls it a fix.
    expect(role('Introduced by #3411.\nFixed by #3411 and #14502.')).toEqual({
      3411: 'context',
      14502: 'fix',
    });
    // Under a Fix heading, a list line with no wording of its own is the fix; under References it is ambiguous.
    expect(
      role('## Fix Commit(s)\n\n- PR: #64370\n\n## References\n\n- https://github.com/own/tool/pull/7'),
    ).toEqual({
      64370: 'fix',
      7: 'ambiguous',
      'https://github.com/own/tool/pull/7': 'ambiguous',
    });
    // A Remediation heading is the maintainers' fix; a Suggested remediation is the reporter's advice.
    expect(
      role('## Remediation\n\n[PR #7457](https://github.com/own/tool/pull/7457), in 0.14.0.')[7457],
    ).toBe('fix');
    expect(role('## Suggested remediation\n\nSee #7457.')).toEqual({});
    expect(
      role(
        '### Affected versions and remediation\n\n[Owner-role change](https://github.com/own/tool/pull/1383)',
      )[1383],
    ).toBe('ambiguous');
    // A fix cue after the link counts only when it is about the link, not in another clause of the sentence.
    expect(role('#12 made the route public, upgrade to the patched release.')).toEqual({});
    expect(role('PR #12 made the route public; 1.4.2 is patched.')).toEqual({ 12: 'ambiguous' });
    expect(
      role('https://github.com/own/tool/pull/12 changed the default, so upgrade to a fixed version.'),
    ).toEqual({ 12: 'ambiguous', 'https://github.com/own/tool/pull/12': 'ambiguous' });
    expect(role('#12 fixes this. PR #13, which fixed the parser. See #14 for the fix.')).toEqual({
      12: 'fix',
      13: 'fix',
      14: 'fix',
    });
    expect(
      role('Two related closed pull requests are [#17 \u2014 fix(git): refuse a junction](#x).'),
    ).toEqual({
      17: 'context',
    });
    expect(role('## Credit\n\nRemediation by @dev in PR #16 (token lifetime, GHSA fix).')).toEqual({
      16: 'fix',
    });
    expect(role('[#15](https://github.com/own/tool/pull/15) is the fix.')).toEqual({
      15: 'fix',
      'https://github.com/own/tool/pull/15': 'fix',
    });
    // A deployed revision is not the fix itself, and fenced code is skipped.
    const sha = 'a'.repeat(40);
    expect(
      role(
        `Fixed and deployed in [x](https://github.com/own/tool/commit/${sha}).\n\`\`\`\nfixed in #5\n\`\`\``,
      ),
    ).toEqual({
      [`https://github.com/own/tool/commit/${sha}`]: 'ambiguous',
    });
  });

  it('linkMentions: a text of thousands of links is read in bounded time and keeps at most MAX_TEXT_URLS + MAX_TEXT_PRS', () => {
    // protects=the Worker's CPU budget; fails_when=each link re-reads its whole sentence or the list grows unbounded.
    const line = Array.from(
      { length: 5000 },
      (_, i) => `https://github.com/own/tool/pull/${i + 1} fixed #${i + 1}`,
    ).join(' ');
    const t0 = Date.now();
    const got = linkMentions(line, 'own/tool');
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(got.length).toBe(MAX_TEXT_URLS + MAX_TEXT_PRS);
  });
});
