import { describe, expect, it } from 'vitest';
import { type Exec, execD1, inlineParams, sqlLiteral, summarise } from './fix-commits-backfill';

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

describe('summarise', () => {
  it('counts keys, upserts and deletes per source; a key with two sources counts in both', () => {
    const plan = summarise(10, [
      {
        key: 'CVE-1',
        upserts: [{} as never, {} as never],
        deletes: [],
        sources: ['github-repo-advisories', 'osv'],
      },
      { key: 'CVE-2', upserts: [], deletes: [{}], sources: ['cve-list'] },
    ]);
    expect(plan).toEqual({
      keysRead: 10,
      keys: ['CVE-1', 'CVE-2'],
      upserts: 2,
      deletes: 1,
      bySource: {
        'cve-list': { keys: 1, upserts: 0, deletes: 1 },
        'github-repo-advisories': { keys: 1, upserts: 2, deletes: 0 },
        osv: { keys: 1, upserts: 2, deletes: 0 },
      },
    });
  });
});
