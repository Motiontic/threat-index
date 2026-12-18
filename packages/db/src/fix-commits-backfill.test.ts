import { describe, expect, it } from 'vitest';
import {
  applyBackfill,
  applyBlockers,
  type Exec,
  execD1,
  fixRefKeys,
  inlineParams,
  sqlLiteral,
  summarise,
} from './fix-commits-backfill';

describe('sqlLiteral', () => {
  it('quotes strings with doubled quotes and maps the other types', () => {
    expect(sqlLiteral("o'brien")).toBe("'o''brien'");
    expect(sqlLiteral(null)).toBe('NULL');
    expect(sqlLiteral(undefined)).toBe('NULL');
    expect(sqlLiteral(3)).toBe('3');
    expect(sqlLiteral(true)).toBe('1');
    expect(() => sqlLiteral(Number.NaN)).toThrow();
    expect(() => sqlLiteral('a\u0000b')).toThrow(/NUL/);
    expect(() => sqlLiteral({})).toThrow();
  });
});

describe('inlineParams', () => {
  it('numbered placeholders, reused and out of order', () => {
    expect(inlineParams('UPDATE b SET n = n + ?1 WHERE d = ?2 AND n + ?1 <= ?3', [5, 'day', 9])).toBe(
      "UPDATE b SET n = n + 5 WHERE d = 'day' AND n + 5 <= 9",
    );
  });
  it('bare placeholders take the next number', () => {
    expect(inlineParams('WHERE (a, b) IN (VALUES (?, ?), (?, ?))', ['x', 'y', 'z', "w'"])).toBe(
      "WHERE (a, b) IN (VALUES ('x', 'y'), ('z', 'w'''))",
    );
  });
  it('leaves ? inside quoted strings and identifiers alone', () => {
    expect(inlineParams(`SELECT '?1', "q?" FROM t WHERE json_extract(value, '$.a') = ?1`, ['v'])).toBe(
      `SELECT '?1', "q?" FROM t WHERE json_extract(value, '$.a') = 'v'`,
    );
    expect(inlineParams("SELECT 'it''s ?' WHERE x = ?1", [1])).toBe("SELECT 'it''s ?' WHERE x = 1");
  });
  it('a JSON parameter with quotes and semicolons stays one literal', () => {
    const json = JSON.stringify([{ a: "o'b; DROP TABLE x" }]);
    expect(inlineParams('SELECT * FROM json_each(?1)', [json])).toBe(
      `SELECT * FROM json_each('[{"a":"o''b; DROP TABLE x"}]')`,
    );
  });
  it('refuses a missing or unused parameter', () => {
    expect(() => inlineParams('WHERE a = ?2', ['x'])).toThrow(/no parameter/);
    expect(() => inlineParams('WHERE a = ?1', ['x', 'y'])).toThrow(/used/);
    expect(() => inlineParams("WHERE a = 'x", [])).toThrow(/unterminated/);
  });
});

describe('execD1', () => {
  it('batch sends one call with every statement and maps the results in order', async () => {
    const calls: Array<{ db: string; sql: string }> = [];
    const exec: Exec = async (db, sql) => {
      calls.push({ db, sql });
      return [{ results: [{ n: 1 }] }, { results: [], meta: { changes: 2 } }];
    };
    const d1 = execD1(exec, 'ti_advisories_staging');
    const res = await d1.batch([
      d1.prepare('SELECT ?1 AS n').bind(1),
      d1.prepare('DELETE FROM t WHERE k = ?1').bind('a'),
    ]);
    expect(calls).toEqual([
      { db: 'ti_advisories_staging', sql: "SELECT 1 AS n;\nDELETE FROM t WHERE k = 'a'" },
    ]);
    expect(res.map((r) => r.results)).toEqual([[{ n: 1 }], []]);
    expect(res[1]?.meta.changes).toBe(2);
  });
  it('first() gives the first row, or a column of it, or null', async () => {
    const d1 = execD1(async () => [{ results: [{ d1_writes: 7 }] }], 'x');
    expect(await d1.prepare('SELECT d1_writes FROM budget WHERE day = ?1').bind('d').first()).toEqual({
      d1_writes: 7,
    });
    expect(await d1.prepare('SELECT 1').first('d1_writes')).toBe(7);
    const empty = execD1(async () => [{ results: [] }], 'x');
    expect(await empty.prepare('SELECT 1').first()).toBeNull();
  });
  it('refuses a result count that does not match the statements', async () => {
    const d1 = execD1(async () => [], 'x');
    await expect(d1.prepare('SELECT 1').run()).rejects.toThrow(/1 statements sent, 0 results/);
  });
});

describe('fixRefKeys', () => {
  it('pages by key and leaves out every key an excluded source names', async () => {
    const sqls: string[] = [];
    const pages = [[{ vuln_key: 'A' }, { vuln_key: 'B' }], [{ vuln_key: 'C' }]];
    const d1 = execD1(async (_db, sql) => {
      sqls.push(sql);
      return [{ results: pages.shift() ?? [] }];
    }, 'x');
    expect(await fixRefKeys(d1, { source: 'cve-list', exclude: ['github-repo-advisories'] }, 2)).toEqual([
      'A',
      'B',
      'C',
    ]);
    expect(sqls[0]).toBe(
      "SELECT DISTINCT vuln_key FROM fix_refs WHERE vuln_key > '' AND source = 'cve-list' AND vuln_key NOT IN (SELECT vuln_key FROM fix_refs WHERE source IN (SELECT value FROM json_each('[\"github-repo-advisories\"]'))) ORDER BY vuln_key LIMIT 2",
    );
    expect(sqls[1]).toContain("vuln_key > 'B'");
  });
});

describe('summarise', () => {
  const row = (repo: string, ref: string, grade: string | null) =>
    ({ vuln_key: 'CVE-1', repo, ref, grade }) as never;
  const ref = (source: string, repo: string, r: string) =>
    ({ source, repo, ref: r, vuln_key: 'CVE-1' }) as never;
  const A = 'a'.repeat(40);
  const B = 'b'.repeat(40);
  const C = 'c'.repeat(40);

  it('counts new rows, grade gains and derived fix_refs per naming source', () => {
    const plan = summarise(10, [
      {
        key: 'CVE-1',
        // A: new and gold (cve-list, nvd). B: stored with no grade, now silver (repo advisories). C: silver to none.
        upserts: [
          row('https://x/o/r.git', A, 'gold'),
          row('https://github.com/o/r', B, 'silver'),
          row('https://github.com/o/r', C, null),
        ],
        deletes: [],
        sources: ['cve-list', 'github-repo-advisories', 'nvd'],
        refs: [
          ref('cve-list', 'https://x/o/r', A),
          ref('nvd', 'https://x/o/r.git', A),
          ref('github-repo-advisories', 'https://github.com/o/r', B),
          ref('github-repo-advisories', 'https://github.com/o/r', C),
        ],
        stored: [row('https://github.com/o/r', B, null), row('https://github.com/o/r', C, 'silver')],
      },
      { key: 'CVE-2', upserts: [], deletes: [{}], sources: ['osv'], refs: [], stored: [] },
    ]);
    expect(plan).toMatchObject({ keysRead: 10, keys: ['CVE-1', 'CVE-2'], deletes: 1 });
    expect(plan).toMatchObject({ upserts: 3, newRows: 1, gold: 1, silver: 1, downgraded: 1 });
    expect(plan.bySource).toEqual({
      'cve-list': { keys: 1, refsDerived: 1, upserts: 1, newRows: 1, gold: 1, silver: 0, downgraded: 0 },
      nvd: { keys: 1, refsDerived: 1, upserts: 1, newRows: 1, gold: 1, silver: 0, downgraded: 0 },
      'github-repo-advisories': {
        keys: 1,
        refsDerived: 0,
        upserts: 2,
        newRows: 0,
        gold: 0,
        silver: 1,
        downgraded: 1,
      },
      osv: { keys: 1, refsDerived: 0, upserts: 0, newRows: 0, gold: 0, silver: 0, downgraded: 0 },
    });
  });
});

describe('apply refuses deletes and downgrades', () => {
  it('applyBlockers names each reason', () => {
    expect(applyBlockers({ deletes: 0, downgraded: 0 })).toEqual([]);
    expect(applyBlockers({ deletes: 2, downgraded: 1 })).toEqual([
      '2 fix_commits rows would be deleted',
      '1 fix_commits rows would lose their grade or drop a tier',
    ]);
  });

  // fails_when=a batch whose fresh plan deletes a row is derived anyway (a write reaches D1).
  it('applyBackfill re-plans each batch and writes nothing when it would delete', async () => {
    const sqls: string[] = [];
    const stored = {
      vuln_key: 'CVE-1',
      repo: 'https://github.com/o/r',
      ref: 'a'.repeat(40),
      grade: null,
      first_seen: 't',
    };
    const exec: Exec = async (_db, sql) => {
      sqls.push(sql);
      // planFixCommitsFor reads fix_refs (none left) and fix_commits (one row): the derive would delete it.
      return [{ results: [] }, { results: [stored] }];
    };
    const d1 = execD1(exec, 'x');
    await expect(applyBackfill({ ti_advisories: d1, ti_control: d1 }, ['CVE-1'])).rejects.toThrow(
      /apply stopped before keys CVE-1..CVE-1: 1 fix_commits rows would be deleted/,
    );
    expect(sqls).toHaveLength(1);
    expect(sqls[0]).toMatch(/^SELECT \* FROM fix_refs/);
  });
});
