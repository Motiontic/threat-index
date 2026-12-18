import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

/**
 * Every write of `fix_refs` goes through `writeRows` (./write), which derives `fix_commits` from it. On 19 Dec 2026
 * the collector's in-Worker step wrote `fix_refs` without the derive the loader ran, so Worker sources never got
 * fix commits. These checks fail if a module reaches the plain writer or writes `fix_refs` with its own SQL.
 */

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SKIP = new Set(['node_modules', 'dist', '.wrangler', 'test', 'fixtures', 'evidence']);

function sources(dir: string): string[] {
  const out: string[] = [];
  let entries: import('node:fs').Dirent[];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (SKIP.has(e.name)) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...sources(p));
    else if (/\.(ts|mts|mjs|js)$/.test(e.name) && !/\.test\.(ts|mts)$/.test(e.name)) out.push(p);
  }
  return out;
}

const files = ['apps', 'packages', 'e2b', 'scripts']
  .flatMap((d) => sources(join(ROOT, d)))
  .map((p) => ({ path: relative(ROOT, p), text: readFileSync(p, 'utf8') }));

describe('fix_refs write paths', () => {
  it('finds the source tree', () => {
    expect(files.some((f) => f.path === 'apps/collector/src/step.ts')).toBe(true);
    expect(files.some((f) => f.path === 'apps/loader/src/consume.ts')).toBe(true);
  });

  it('only ./write and ./fix-commits use the plain writer', () => {
    const allowed = new Set([
      'packages/db/src/write.ts',
      'packages/db/src/fix-commits.ts',
      'packages/db/src/write-rows.ts',
    ]);
    const users = files
      .filter((f) => /write-rows['"]|\bwriteRowsOnly\b/.test(f.text))
      .map((f) => f.path)
      .filter((p) => !allowed.has(p));
    expect(users).toEqual([]);
  });

  it('no module writes fix_refs with its own SQL', () => {
    const own =
      /\b(INSERT|REPLACE)\s+(OR\s+\w+\s+)?INTO\s+fix_refs\b|\bUPDATE\s+fix_refs\b|\bDELETE\s+FROM\s+fix_refs\b/i;
    expect(files.filter((f) => own.test(f.text)).map((f) => f.path)).toEqual([]);
  });

  it('the loader and the collector write data rows through @ti/db/write', () => {
    const uses = (p: string, fn: string) => {
      const text = files.find((f) => f.path === p)?.text ?? '';
      expect(text, p).toMatch(new RegExp(`import \\{[^}]*\\b${fn}\\b[^}]*\\} from '@ti/db/write'`));
    };
    uses('apps/loader/src/consume.ts', 'writeRows');
    uses('apps/collector/src/deps.ts', 'writeRowParts');
  });
});
