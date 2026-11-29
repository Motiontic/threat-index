import { STACK_VERSION_CHECKS, TOOL_VULN_VIA } from '@ti/core/tools';
import { expect, it } from 'vitest';
import { AFFECTED_COLUMNS, AFFECTED_KEY, PACKAGE_ADVISORY_COLUMNS } from './affected';
import {
  ADVISORY_STATUSES,
  CHANGE_KINDS,
  COLUMNS,
  INCIDENT_KINDS,
  type LinkTable,
  PRIMARY_KEYS,
  SIGNAL_KINDS,
} from './tables';

interface GlobImportMeta {
  glob(pattern: string, options: { query: string; import: string; eager: true }): Record<string, string>;
}
const files = (import.meta as unknown as GlobImportMeta).glob('../../db/migrations/*/*.sql', {
  query: '?raw',
  import: 'default',
  eager: true,
});
// Sorted by path: each database's migrations run in file order (databases never share a table name).
const sql = Object.keys(files)
  .sort()
  .map((k) => files[k])
  .join('\n');

interface Col {
  name: string;
  required: boolean; // NOT NULL (or primary key) with no default
}

function splitTop(body: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  let quoted = false;
  for (const ch of body) {
    if (ch === "'") quoted = !quoted;
    if (quoted) {
      cur += ch;
      continue;
    }
    if (ch === '(') depth++;
    if (ch === ')') depth--;
    if (ch === ',' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
    } else cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

type Table = { cols: Col[]; pk: string[]; checks: Map<string, string[]> };

function parseCreate(body: string): Table {
  const cols: Col[] = [];
  let pk: string[] = [];
  const checks = new Map<string, string[]>();
  for (const part of splitTop(body)) {
    const tablePk = /^PRIMARY KEY \(([^)]*)\)/.exec(part);
    if (tablePk) {
      pk = (tablePk[1] as string).split(',').map((s) => s.trim());
      continue;
    }
    const colName = (/^(\w+)/.exec(part) as RegExpExecArray)[1] as string;
    const inlinePk = /PRIMARY KEY/.test(part);
    if (inlinePk) pk = [colName];
    cols.push({ name: colName, required: (/NOT NULL/.test(part) || inlinePk) && !/DEFAULT/.test(part) });
    const check = /CHECK \(\w+ IN \(([^)]*)\)\)/.exec(part);
    if (check)
      checks.set(
        colName,
        [...(check[1] as string).matchAll(/'([^']*)'/g)].map((x) => x[1] as string),
      );
  }
  return { cols, pk, checks };
}

/**
 * Applies CREATE TABLE, DROP TABLE, ALTER TABLE ... RENAME TO and ALTER TABLE ... ADD COLUMN in one pass, in
 * the order they appear, so a table rebuilt through a temporary table (and rebuilt again later) ends as its
 * final definition.
 */
function parseTables(text: string): Map<string, Table> {
  const out = new Map<string, Table>();
  const clean = text.replace(/--[^\n]*/g, '');
  const statement = new RegExp(
    [
      'CREATE TABLE (\\w+) \\(([\\s\\S]*?)\\)\\s*(?:WITHOUT ROWID)?\\s*;',
      'DROP TABLE (?:IF EXISTS )?(\\w+)\\s*;',
      'ALTER TABLE (\\w+) RENAME TO (\\w+)\\s*;',
      'ALTER TABLE (\\w+) ADD COLUMN (\\w+)([^;]*);',
    ].join('|'),
    'g',
  );
  // Refuse what the reader cannot apply, so a future migration cannot slip past the schema check.
  if (/CREATE TABLE IF NOT EXISTS/i.test(clean))
    throw new Error('CREATE TABLE IF NOT EXISTS is not supported');
  for (const m of clean.matchAll(/ALTER TABLE\s+\w+\s+(\w+(?:\s+\w+)?)/gi)) {
    const form = (m[1] as string).toUpperCase();
    if (!form.startsWith('RENAME TO') && !form.startsWith('ADD COLUMN'))
      throw new Error(`unsupported ALTER TABLE form: ${m[0]}`);
  }
  for (const m of clean.matchAll(statement)) {
    const [, create, body, drop, from, to, addTo, col, rest] = m as unknown as (string | undefined)[];
    if (create !== undefined) {
      out.set(create, parseCreate(body as string));
    } else if (drop !== undefined) {
      if (!out.delete(drop)) throw new Error(`DROP of unknown table ${drop}`);
    } else if (from !== undefined) {
      const t = out.get(from);
      if (!t) throw new Error(`RENAME of unknown table ${from}`);
      out.set(to as string, t);
      out.delete(from);
    } else {
      const t = out.get(addTo as string);
      if (!t) throw new Error(`ALTER TABLE on unknown table ${addTo}`);
      t.cols.push({
        name: col as string,
        required: /NOT NULL/.test(rest as string) && !/DEFAULT/.test(rest as string),
      });
    }
  }
  return out;
}

const tables = parseTables(sql);
const linked = Object.keys(COLUMNS) as LinkTable[];

it('the migrations declare every table the linker writes', () => {
  for (const t of linked) expect(tables.has(t), t).toBe(true);
});

it.each(linked)('COLUMNS and PRIMARY_KEYS for %s equal the CREATE TABLE', (t) => {
  const sqlTable = tables.get(t);
  expect(COLUMNS[t]).toEqual(sqlTable?.cols.map((c) => c.name));
  expect(PRIMARY_KEYS[t]).toEqual(sqlTable?.pk);
});

it.each(linked)('every NOT NULL column without a default in %s is always written', (t) => {
  for (const c of tables.get(t)?.cols ?? []) if (c.required) expect(COLUMNS[t]).toContain(c.name);
});

it('change and signal kinds equal the CHECK lists', () => {
  expect([...CHANGE_KINDS].sort()).toEqual([...(tables.get('changes')?.checks.get('kind') ?? [])].sort());
  expect([...SIGNAL_KINDS].sort()).toEqual([...(tables.get('signals')?.checks.get('kind') ?? [])].sort());
  expect([...ADVISORY_STATUSES].sort()).toEqual(
    [...(tables.get('advisories')?.checks.get('status') ?? [])].sort(),
  );
  expect([...INCIDENT_KINDS].sort()).toEqual([...(tables.get('incidents')?.checks.get('kind') ?? [])].sort());
});

it('the package-table columns and keys equal the CREATE TABLEs in migration 0002', () => {
  expect([...AFFECTED_COLUMNS]).toEqual(tables.get('affected')?.cols.map((c) => c.name));
  expect([...AFFECTED_KEY]).toEqual(tables.get('affected')?.pk);
  expect([...PACKAGE_ADVISORY_COLUMNS]).toEqual(tables.get('package_advisories')?.cols.map((c) => c.name));
});

it('tool_vulns.via and stack_events.version_check equal the CHECK lists, and the new tables parse', () => {
  expect([...TOOL_VULN_VIA]).toEqual(tables.get('tool_vulns')?.checks.get('via'));
  expect([...STACK_VERSION_CHECKS]).toEqual(tables.get('stack_events')?.checks.get('version_check'));
  expect(tables.get('changes')?.cols.map((c) => c.name)).toEqual([
    'id',
    'entity_key',
    'kind',
    'old',
    'new',
    'at',
    'source',
    'event_at',
    'quiet',
  ]);
});

it('parseTables refuses forms it cannot read', () => {
  const ok = 'CREATE TABLE t (a TEXT PRIMARY KEY);';
  expect(() => parseTables(`${ok}\nALTER TABLE t DROP COLUMN a;`)).toThrow(/unsupported ALTER TABLE/);
  expect(() => parseTables(`${ok}\nALTER TABLE t RENAME COLUMN a TO b;`)).toThrow(/unsupported ALTER TABLE/);
  expect(() => parseTables('CREATE TABLE IF NOT EXISTS u (a TEXT PRIMARY KEY);')).toThrow(/IF NOT EXISTS/);
  expect(parseTables(`${ok}\nALTER TABLE t ADD COLUMN b TEXT;`).get('t')?.cols).toHaveLength(2);
});
