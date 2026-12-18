import { describe, expect, it } from 'vitest';
import {
  deriveFixCommits,
  type FixCommitRow,
  type FixRefRow,
  fixUrl,
  gradeOf,
  KERNEL_STABLE_REPO,
  normaliseRepo,
  parseRef,
} from './fix-commits';
import type { FixKind } from './types';

// SPEC fix-sources-cve, owner decisions of 2026-12-17: the four defects and the gold/silver grades.

const V = 'CVE-2026-1';
const NOW = '2026-12-17T00:00:00.000Z';
const sha = (c: string) => c.repeat(40);

function ref(over: Partial<FixRefRow> & { kind: FixKind; ref: string }): FixRefRow {
  return {
    source: 'github-advisory-db',
    source_id: 'GHSA-a',
    repo: 'https://github.com/o/r',
    vuln_key: V,
    ecosystem: null,
    published: '2026-11-01T00:00:00.000Z',
    record_modified: '2026-11-02T00:00:00.000Z',
    ...over,
  };
}
const derive = (refs: FixRefRow[], stored: FixCommitRow[] = []) => deriveFixCommits(V, refs, stored, NOW);

describe('fixUrl points at the commit on every known host (defect 1)', () => {
  // protects=a stored url always names the commit; fails_when=a non-forge row gets a bare repo link or the wrong
  // page shape; no_claim=that every template page loads today (probed 2026-12-17, see docs/fix-commits.md).
  it('builds the commit page per host type', () => {
    const s = sha('a');
    const cases: [string, string][] = [
      [
        'https://invent.kde.org/frameworks/kcodecs',
        `https://invent.kde.org/frameworks/kcodecs/-/commit/${s}`,
      ],
      ['https://gitlab.gnome.org/GNOME/glib', `https://gitlab.gnome.org/GNOME/glib/-/commit/${s}`],
      [
        'https://git.osgeo.org/gitea/postgis/postgis',
        `https://git.osgeo.org/gitea/postgis/postgis/commit/${s}`,
      ],
      ['https://codeberg.org/a/b', `https://codeberg.org/a/b/commit/${s}`],
      [
        'https://android.googlesource.com/platform/external/libhevc',
        `https://android.googlesource.com/platform/external/libhevc/+/${s}`,
      ],
      ['https://code.qt.io/qt/qtbase', `https://code.qt.io/cgit/qt/qtbase.git/commit/?id=${s}`],
      [
        'https://sourceware.org/git/binutils-gdb.git',
        `https://sourceware.org/git/?p=binutils-gdb.git;a=commit;h=${s}`,
      ],
      ['https://git.qemu.org/git/qemu.git', `https://git.qemu.org/?p=qemu.git;a=commit;h=${s}`],
      ['https://git.code.sf.net/p/matio/matio', `https://sourceforge.net/p/matio/matio/ci/${s}/`],
      ['https://git.ghostscript.com/mupdf.git', `https://git.ghostscript.com/?p=mupdf.git;a=commit;h=${s}`],
      ['https://w1.fi/srv/git/hostap.git', `https://w1.fi/cgit/hostap/commit/?id=${s}`],
      [
        'https://anongit.freedesktop.org/git/poppler/poppler.git',
        `https://cgit.freedesktop.org/poppler/poppler/commit/?id=${s}`,
      ],
      [
        'https://gitbox.apache.org/repos/asf/commons-compress.git',
        `https://gitbox.apache.org/repos/asf?p=commons-compress.git;a=commit;h=${s}`,
      ],
      ['https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux', `https://git.kernel.org/linus/${s}`],
    ];
    for (const [repo, url] of cases) expect(fixUrl(repo, { sha: s }), repo).toBe(url);
  });

  it('gives no url for an unknown host, a short SHA, or a PR off GitHub and GitLab', () => {
    expect(fixUrl('https://git.example.org/x', { sha: sha('a') })).toBeNull();
    expect(fixUrl('https://github.com/o/r', { sha: 'a'.repeat(39) })).toBeNull();
    expect(fixUrl('https://bitbucket.org/t/r', { pr: 3 })).toBeNull();
    expect(fixUrl('https://invent.kde.org/a/b', { pr: 3 })).toBe(
      'https://invent.kde.org/a/b/-/merge_requests/3',
    );
  });

  it('a row whose host has no commit page is not stored, and a stored one is deleted', () => {
    const odd = ref({ kind: 'git_range', ref: sha('a'), repo: 'https://git.example.org/x' });
    expect(derive([odd]).upserts).toEqual([]);
    const stored = { vuln_key: V, repo: 'https://git.example.org/x', ref: sha('a') } as FixCommitRow;
    expect(derive([odd], [stored]).deletes).toEqual([
      { vuln_key: V, repo: 'https://git.example.org/x', ref: sha('a') },
    ]);
  });
});

describe('normaliseRepo keeps a clone URL that needs .git (defect 2)', () => {
  // protects=a stored repo clones; fails_when=.git is stripped where the bare URL does not clone, or kept on a
  // forge (two names for one repo); no_claim=that every host clones (some refuse anonymous https).
  it('strips .git on forges, googlesource and git.kernel.org only', () => {
    expect(normaliseRepo('https://github.com/O/R.git')).toBe('https://github.com/o/r');
    expect(normaliseRepo('https://invent.kde.org/frameworks/kcodecs.git')).toBe(
      'https://invent.kde.org/frameworks/kcodecs',
    );
    expect(normaliseRepo('https://chromium.googlesource.com/a/b.git')).toBe(
      'https://chromium.googlesource.com/a/b',
    );
    expect(normaliseRepo('https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git')).toBe(
      'https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux',
    );
    expect(normaliseRepo('https://git.ghostscript.com/ghostpdl.git')).toBe(
      'https://git.ghostscript.com/ghostpdl.git',
    );
    expect(normaliseRepo('git://sourceware.org/git/binutils-gdb.git/')).toBe(
      'https://sourceware.org/git/binutils-gdb.git',
    );
  });

  it('is idempotent on what it returns', () => {
    for (const r of ['https://git.ghostscript.com/ghostpdl.git', 'https://w1.fi/srv/git/hostap.git'])
      expect(normaliseRepo(normaliseRepo(r) as string)).toBe(r);
  });
});

describe('only full 40-hex SHAs are refs (defect 3)', () => {
  // protects=no truncated SHA is stored or served; fails_when=a 7..39 character ref parses; no_claim=none.
  it('parseRef rejects short and truncated SHAs', () => {
    expect(parseRef('a'.repeat(39))).toBeNull();
    expect(parseRef('abcdef1')).toBeNull();
    expect(parseRef(sha('a'))).toEqual({ sha: sha('a') });
    expect(parseRef('pr:12')).toEqual({ pr: 12 });
  });

  it('a stored short-SHA row is deleted on the next derive', () => {
    const stored = { vuln_key: V, repo: 'https://github.com/o/r', ref: 'abcdef1' } as FixCommitRow;
    const plan = derive([ref({ kind: 'ref_fix', ref: 'abcdef1' })], [stored]);
    expect(plan.upserts).toEqual([]);
    expect(plan.deletes).toEqual([{ vuln_key: V, repo: 'https://github.com/o/r', ref: 'abcdef1' }]);
  });
});

describe('grades: gold, silver and the OSS-Fuzz label', () => {
  // protects=the owner's tier definitions; fails_when=a bisected-only row is gold, a PR is graded, or patch_ref
  // splits into two tiers; no_claim=measured precision (docs/evidence/fix-sources-cve).
  const one = (refs: FixRefRow[]) => {
    const u = derive(refs).upserts[0] as FixCommitRow;
    return `${u.origin}/${u.confidence}/${u.grade}/${u.bisected}`;
  };
  const cna = (o: Partial<FixRefRow> & { kind: FixKind; ref: string }) =>
    ref({ source: 'cve-list', source_id: V, ...o });

  it('kernel cna_git is gold; patch_ref commits are silver; PRs are never graded', () => {
    expect(one([cna({ kind: 'git_range', ref: sha('a'), repo: KERNEL_STABLE_REPO })])).toBe(
      'cna_git/high/gold/0',
    );
    expect(one([cna({ kind: 'ref_fix', ref: sha('a') })])).toBe('patch_ref/medium/silver/0');
    expect(one([ref({ source: 'nvd', source_id: V, kind: 'pr', ref: 'pr:4' })])).toBe('patch_ref/low/null/0');
    expect(one([ref({ kind: 'git_range', ref: 'pr:4' })])).toBe('advisory/low/null/0');
  });

  // Owner rule: gold is kernel cna_git only (review of #104 found 6 non-kernel cna_git rows, e.g. openthread and
  // zlib-ng/minizip-ng, about to become gold). fails_when=another CNA's git range is gold.
  it('a cna_git commit outside the kernel trees is silver', () => {
    expect(one([cna({ kind: 'git_range', ref: sha('a') })])).toBe('cna_git/high/silver/0');
    expect(
      one([cna({ kind: 'git_range', ref: sha('a'), repo: 'https://github.com/zlib-ng/minizip-ng' })]),
    ).toBe('cna_git/high/silver/0');
  });

  // Owner decision 2026-12-17 (advisory high measured 56/59 = 94.9%): advisory high is silver, not gold.
  it('advisory high is silver unless only OSS-Fuzz bisection names it', () => {
    expect(one([ref({ source: 'osv', source_id: 'PYSEC-2024-1', kind: 'git_range', ref: sha('a') })])).toBe(
      'advisory/high/silver/0',
    );
    const fuzz = ref({ source: 'osv', source_id: 'OSV-2021-1', kind: 'git_range', ref: sha('a') });
    expect(one([fuzz])).toBe('advisory/high/null/1');
    // Two OSS-Fuzz records are still only bisection.
    expect(one([fuzz, { ...fuzz, source_id: 'OSV-2021-2' }])).toBe('advisory/high/null/1');
    // A second, independent record naming the commit lifts it out of bisected-only.
    expect(one([fuzz, ref({ kind: 'ref_web', ref: sha('a') })])).toBe('advisory/high/silver/0');
    // An OSS-Fuzz reference link alone is not a bisection: not high, not bisected.
    expect(one([{ ...fuzz, kind: 'ref_web' }])).toBe('advisory/medium/null/0');
  });

  it('advisory medium and low are ungraded', () => {
    expect(one([ref({ kind: 'ref_fix', ref: sha('a') })])).toBe('advisory/medium/null/0');
    expect(gradeOf('advisory', 'low', false, false)).toBeNull();
  });

  it('a grade change is a content change (the row is rewritten)', () => {
    const first = derive([ref({ source: 'osv', source_id: 'OSV-2021-1', kind: 'git_range', ref: sha('a') })]);
    const stored = first.upserts;
    const again = derive(
      [
        ref({ source: 'osv', source_id: 'OSV-2021-1', kind: 'git_range', ref: sha('a') }),
        ref({ kind: 'ref_web', ref: sha('a') }),
      ],
      stored,
    );
    expect(again.upserts.map((u) => `${u.grade}/${u.bisected}`)).toEqual(['silver/0']);
  });
});

describe('one repo named with and without .git (review finding 3)', () => {
  // protects=two records naming one commit join even when one writes `.git`; fails_when=they become two rows, or
  // a stored row under the other spelling is kept beside the new one; no_claim=which spelling clones (host-specific).
  const a = 'https://git.savannah.gnu.org/git/wget.git';
  const b = 'https://git.savannah.gnu.org/git/wget';
  it('joins the spellings, keeps the .git one, and counts both records', () => {
    const plan = derive([
      ref({ source: 'osv', source_id: 'PYSEC-1', kind: 'ref_web', ref: sha('a'), repo: b }),
      ref({ kind: 'ref_web', ref: sha('a'), repo: a }),
    ]);
    expect(plan.upserts.map((u) => [u.repo, u.confidence])).toEqual([[a, 'high']]);
  });
  it('moves a row stored under the other spelling, keeping first_seen', () => {
    const old = derive([ref({ kind: 'ref_web', ref: sha('a'), repo: b })]).upserts[0] as FixCommitRow;
    const stored = [{ ...old, first_seen: '2026-01-01T00:00:00.000Z' }];
    const plan = derive([ref({ kind: 'ref_web', ref: sha('a'), repo: a })], stored);
    expect(plan.upserts.map((u) => [u.repo, u.first_seen])).toEqual([[a, '2026-01-01T00:00:00.000Z']]);
    expect(plan.deletes).toEqual([{ vuln_key: V, repo: b, ref: sha('a') }]);
  });
});
