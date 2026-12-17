// SPEC fix-sources-cve AC8: migration 0007 applies after 0006 to a table that already holds #80's rows; those rows
// read origin = 'advisory', are graded by the loader's rule (advisory high is silver), short SHAs are deleted, and the CHECKs hold.
import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

interface Migration {
  name: string;
  queries: string[];
}
const all = env as unknown as { MIGRATIONS: Record<string, Migration[]>; DB_ADVISORIES: D1Database };
const db = all.DB_ADVISORIES;
const queriesOf = (name: string) => {
  const m = all.MIGRATIONS.DB_ADVISORIES?.find((x) => x.name.startsWith(name));
  if (!m) throw new Error(`no advisories migration ${name}`);
  return m.queries;
};
const run = (queries: string[]) => db.batch(queries.map((q) => db.prepare(q)));

const SHA = (c: string) => c.repeat(40);
const ev = (...e: [string, string, string][]) =>
  JSON.stringify(e.map(([source, sourceId, kind]) => ({ source, sourceId, kind })));
const insert = (
  key: string,
  ref: string,
  sha: string | null,
  pr: number | null,
  confidence: string,
  evidence: string,
) =>
  db
    .prepare(
      `INSERT INTO fix_commits (vuln_key, repo, ref, sha, pr, url, confidence, evidence, ecosystems, published, first_seen, changed_at)
       VALUES (?1, 'https://github.com/o/r', ?2, ?3, ?4, 'https://github.com/o/r/commit/x', ?5, ?6, '[]', NULL, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`,
    )
    .bind(key, ref, sha, pr, confidence, evidence)
    .run();

describe('advisories 0007_fix_origin', () => {
  it('grades the stored rows, deletes short SHAs and enforces its CHECKs', async () => {
    // Put fix_refs and fix_commits back as 0006 made them (the setup has applied everything), with #80-style rows.
    await db.prepare('DROP TABLE fix_commits').run();
    await db.prepare('DROP TABLE fix_refs').run();
    await run(
      queriesOf('0006').filter((q) =>
        /CREATE\s+TABLE\s+fix_(commits|refs)\b|\bON\s+fix_(commits|refs)\s*\(/.test(q),
      ),
    );
    await insert('CVE-1', SHA('a'), SHA('a'), null, 'high', ev(['github-advisory-db', 'GHSA-1', 'ref_fix']));
    await insert('CVE-2', SHA('b'), SHA('b'), null, 'high', ev(['osv', 'OSV-2024-12', 'git_range']));
    await insert(
      'CVE-3',
      SHA('c'),
      SHA('c'),
      null,
      'high',
      ev(['osv', 'OSV-2024-12', 'git_range'], ['osv', 'PYSEC-1', 'ref_web']),
    );
    await insert('CVE-4', SHA('d'), SHA('d'), null, 'medium', ev(['osv', 'GO-1', 'ref_web']));
    await insert('CVE-5', 'abcdef1', 'abcdef1', null, 'high', ev(['osv', 'GO-2', 'ref_fix']));
    await insert('CVE-6', 'e'.repeat(39), 'e'.repeat(39), null, 'high', ev(['osv', 'GO-3', 'ref_fix']));
    await insert('CVE-7', 'pr:7', null, 7, 'low', ev(['osv', 'GO-4', 'ref_web']));

    await run(queriesOf('0007'));

    const rows = (
      await db
        .prepare(
          'SELECT vuln_key, origin, grade, bisected, own_record, reachable FROM fix_commits ORDER BY vuln_key',
        )
        .all<{
          vuln_key: string;
          origin: string;
          grade: string | null;
          bisected: number;
          own_record: number;
          reachable: number | null;
        }>()
    ).results;
    // Advisory high is silver, never gold (owner decision 2026-12-17); the guards start closed.
    const closed = { own_record: 0, reachable: null };
    expect(rows).toEqual([
      { vuln_key: 'CVE-1', origin: 'advisory', grade: 'silver', bisected: 0, ...closed },
      { vuln_key: 'CVE-2', origin: 'advisory', grade: null, bisected: 1, ...closed },
      { vuln_key: 'CVE-3', origin: 'advisory', grade: 'silver', bisected: 0, ...closed },
      { vuln_key: 'CVE-4', origin: 'advisory', grade: null, bisected: 0, ...closed },
      { vuln_key: 'CVE-7', origin: 'advisory', grade: null, bisected: 0, ...closed },
    ]);
    expect(
      (await db.prepare("SELECT name FROM pragma_table_info('fix_refs') WHERE name = 'cves'").all()).results,
    ).toHaveLength(1);

    await expect(
      db.prepare("UPDATE fix_commits SET origin = 'other' WHERE vuln_key = 'CVE-1'").run(),
    ).rejects.toThrow(/CHECK/i);
    await expect(
      db.prepare("UPDATE fix_commits SET grade = 'bronze' WHERE vuln_key = 'CVE-1'").run(),
    ).rejects.toThrow(/CHECK/i);
    await expect(
      db.prepare("UPDATE fix_commits SET bisected = 2 WHERE vuln_key = 'CVE-1'").run(),
    ).rejects.toThrow(/CHECK/i);
    for (const bad of ['own_record = 2', 'reachable = 2'])
      await expect(
        db.prepare(`UPDATE fix_commits SET ${bad} WHERE vuln_key = 'CVE-1'`).run(),
      ).rejects.toThrow(/CHECK/i);
  });
});
