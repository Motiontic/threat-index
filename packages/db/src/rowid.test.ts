import { expect, it } from 'vitest';
import { ROWID_TABLES, TABLES } from './table-info';

interface GlobImportMeta {
  glob(pattern: string, options: { query: string; import: string; eager: true }): Record<string, string>;
}
const files = (import.meta as unknown as GlobImportMeta).glob('../migrations/*/*.sql', {
  query: '?raw',
  import: 'default',
  eager: true,
});

it('ROWID_TABLES is exactly the tables the migrations create without WITHOUT ROWID', () => {
  const rowid = new Set<string>();
  for (const text of Object.values(files)) {
    const clean = text.replace(/--[^\n]*/g, '');
    for (const m of clean.matchAll(/CREATE TABLE (\w+) \(([\s\S]*?)\n\)([^;]*);/g)) {
      if (!/WITHOUT ROWID/.test(m[3] as string)) rowid.add(m[1] as string);
    }
  }
  expect([...rowid].sort()).toEqual([...ROWID_TABLES].sort());
  for (const t of ROWID_TABLES) expect(TABLES.get(t)?.keyIndex, t).toBe(1);
});
