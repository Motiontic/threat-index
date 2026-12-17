import { describe, expect, it } from 'vitest';
import { archiveCursor, gitArchiveUrl } from './git-archive';

const SHA = '0123456789abcdef0123456789abcdef01234567';

describe('archiveCursor', () => {
  // protects=a manual git first load gets the cursor a scheduled one sends (17 Dec 2026 Vulnrichment double load);
  // fails_when=the archive URL git.ts builds does not map back to its commit, or another repo's or a short-SHA,
  // branch or non-archive URL yields a cursor; no_claim=ti-api storing it (internal-jobs.workers.test.ts).
  it('maps the archive URL a scheduled first load uses back to its commit cursor', () => {
    expect(archiveCursor('cisagov/vulnrichment', gitArchiveUrl('cisagov/vulnrichment', SHA))).toEqual({
      kind: 'commit',
      value: SHA,
    });
    expect(
      archiveCursor('cisagov/vulnrichment', gitArchiveUrl('cisagov/vulnrichment', SHA.toUpperCase())),
    ).toEqual({ kind: 'commit', value: SHA });
    for (const url of [
      gitArchiveUrl('cisagov/other', SHA),
      gitArchiveUrl('cisagov/vulnrichment', SHA.slice(0, 7)),
      gitArchiveUrl('cisagov/vulnrichment', 'develop'),
      `https://github.com/cisagov/vulnrichment/archive/${SHA}.zip`,
      `https://codeload.github.com/cisagov/vulnrichment/tar.gz/${SHA}`,
      `https://github.com/cisagov/vulnrichment/archive/x/${SHA}.tar.gz`,
    ])
      expect(archiveCursor('cisagov/vulnrichment', url), url).toBeNull();
  });
});
