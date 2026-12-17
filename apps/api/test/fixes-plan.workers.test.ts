import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { fixesQuery, parseFixesParams } from '../src/lib/fixes';

// SPEC fix-sources-cve (review finding 2): with the origin and grade filters, every page query still walks an index
// in its sort order (published or first_seen) or the primary key, never the whole table with a sort.

const DB = (env as unknown as { DB_ADVISORIES: D1Database }).DB_ADVISORIES;
const params = (qs: string) => {
  const r = parseFixesParams(new URLSearchParams(qs));
  if (!r.ok) throw new Error(`bad_param ${r.param}`);
  return r.params;
};
const plan = async (qs: string, vulnKey?: string) => {
  const q = fixesQuery(params(qs), vulnKey);
  const rows =
    (
      await DB.prepare(`EXPLAIN QUERY PLAN ${q.sql}`)
        .bind(...q.binds)
        .all<{ detail: string }>()
    ).results ?? [];
  return rows.map((r) => r.detail);
};

describe('fix page query plans', () => {
  it('published order (default, grade=gold, origin=cna_git) reads the published index without a sort', async () => {
    for (const qs of ['', 'grade=gold', 'origin=cna_git', 'grade=silver&since=2024-01-01']) {
      const d = await plan(qs);
      expect(
        d.some((x) => /fix_commits_by_published/.test(x)),
        qs,
      ).toBe(true);
      for (const x of d) expect(x, qs).not.toMatch(/TEMP B-TREE/);
    }
  });

  it('seenSince order reads the first_seen index without a sort', async () => {
    for (const qs of ['seenSince=2026-12-01', 'seenSince=2026-12-01&grade=gold']) {
      const d = await plan(qs);
      expect(
        d.some((x) => /fix_commits_by_seen/.test(x)),
        qs,
      ).toBe(true);
      for (const x of d) expect(x, qs).not.toMatch(/TEMP B-TREE/);
    }
  });

  it('one vulnerability is a primary-key search', async () => {
    const d = await plan('vuln=CVE-2024-1&origin=any', 'CVE-2024-1');
    expect(
      d.some((x) =>
        /SEARCH fix_commits USING PRIMARY KEY|SEARCH fix_commits USING INDEX sqlite_autoindex/.test(x),
      ),
    ).toBe(true);
  });
});
