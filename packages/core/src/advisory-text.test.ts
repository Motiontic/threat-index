import { describe, expect, it } from 'vitest';
import { namesOwnCommit, ownRepoPrs, textUrls } from './advisory-text';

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
});
