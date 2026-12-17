import { describe, expect, it } from 'vitest';
import { cleanFixItem } from '../src/tools/fix-format';

// SPEC fix-sources-cve: grade and bisected reach the agent; a truncated SHA never does.

const SHA = 'e'.repeat(40);
const good = {
  vulnKey: 'CVE-2024-0001',
  repo: 'https://github.com/acme/lib',
  sha: SHA,
  url: `https://github.com/acme/lib/commit/${SHA}`,
  origin: 'cna_git',
  confidence: 'high',
  grade: 'gold',
  ecosystems: [],
  firstSeen: '2026-12-01T00:00:00.000Z',
  evidence: [{ source: 'cve-list', sourceId: 'CVE-2024-0001', kind: 'git_range' }],
};

describe('cleanFixItem grades', () => {
  // protects=the agent sees the buyer's labels; fails_when=an unknown grade or a non-true bisected passes, or a
  // 39-character SHA is shown; no_claim=that the API set them right.
  it('passes grade and bisected through', () => {
    expect(cleanFixItem(good)).toMatchObject({ grade: 'gold', bisected: false });
    expect(cleanFixItem({ ...good, grade: undefined, bisected: true })).toMatchObject({
      grade: null,
      bisected: true,
    });
  });
  it('drops an unknown grade, a non-true bisected, and a truncated SHA', () => {
    expect(cleanFixItem({ ...good, grade: 'bronze' })).toBeNull();
    expect(cleanFixItem({ ...good, bisected: 'yes' })).toBeNull();
    expect(cleanFixItem({ ...good, bisected: false })).toBeNull();
    const short = 'e'.repeat(39);
    expect(
      cleanFixItem({ ...good, sha: short, url: `https://github.com/acme/lib/commit/${short}` }),
    ).toBeNull();
  });
});
