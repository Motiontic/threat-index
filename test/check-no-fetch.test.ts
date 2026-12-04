import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
// @ts-expect-error plain .mjs script without types
import { findViolations, RULES } from '../scripts/check-no-fetch.mjs';

const roots: string[] = [];
function repoWith(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'no-fetch-'));
  roots.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}
afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true });
});

describe('check-no-fetch', () => {
  it('passes on the real repo', () => {
    expect(findViolations()).toEqual([]);
  });

  it('fails on a planted fetch( in apps/mcp/src/tools', () => {
    const root = repoWith({
      'apps/mcp/src/api.ts':
        'export const ok = (env) => env.API.fetch(new Request("https://ti-api.internal/"));',
      'apps/mcp/src/tools/mti_search.ts': 'export async function run(u: string) {\n  return fetch(u);\n}\n',
    });
    expect(findViolations(root)).toEqual([{ file: 'apps/mcp/src/tools/mti_search.ts', line: 2 }]);
  });

  it('catches globalThis.fetch( and env.X.fetch( outside api.ts, and spaced calls', () => {
    const root = repoWith({
      'apps/mcp/src/a.ts': 'globalThis.fetch(u);',
      'apps/mcp/src/b.ts': 'env.API.fetch (req);',
      'apps/mcp/src/c.ts': 'await fetch\n(u);\nawait fetch(u)',
    });
    expect(
      findViolations(root)
        .map((v: { file: string }) => v.file)
        .sort(),
    ).toEqual(['apps/mcp/src/a.ts', 'apps/mcp/src/b.ts', 'apps/mcp/src/c.ts']);
  });

  it('allows api.ts in apps/mcp and the listed files in apps/api, but not other api files', () => {
    const root = repoWith({
      'apps/mcp/src/api.ts': 'fetch(u)',
      'apps/api/src/lib/clerk-api.ts': 'globalThis.fetch(u)',
      'apps/api/src/routes/new.ts': 'fetch(u)',
    });
    expect(findViolations(root)).toEqual([{ file: 'apps/api/src/routes/new.ts', line: 1 }]);
  });

  it('ignores handler definitions and comments', () => {
    const root = repoWith({
      'apps/mcp/src/index.ts':
        'export default {\n  async fetch(request) {},\n};\n// fetch(url) is not allowed\n/* fetch(url) */\n',
      'apps/mcp/src/tasks/t.ts': 'class T {\n  override async fetch(r) {}\n}\n',
    });
    expect(findViolations(root)).toEqual([]);
  });

  it('flags .fetch( property calls and aliasing of fetch, but not handler.fetch(', () => {
    const root = repoWith({
      'apps/mcp/src/a.ts': 'const f = fetch;',
      'apps/mcp/src/b.ts': 'const f = globalThis.fetch;',
      'apps/mcp/src/c.ts': 'const { fetch: f } = globalThis;',
      'apps/mcp/src/d.ts': 'const f = fetch.bind(globalThis);',
      'apps/mcp/src/e.ts': "globalThis['fetch'](u);",
      'apps/mcp/src/f.ts': 'const f = svc.fetch;',
      'apps/mcp/src/g.ts': 'run(fetch);',
      'apps/mcp/src/h.ts': 'await other.fetch(req);',
      'apps/mcp/src/ok.ts': 'const res = await handler.fetch(req, opts);',
    });
    expect(
      findViolations(root)
        .map((v: { file: string }) => v.file.replace('apps/mcp/src/', ''))
        .sort(),
    ).toEqual(['a.ts', 'b.ts', 'c.ts', 'd.ts', 'e.ts', 'f.ts', 'g.ts', 'h.ts']);
  });

  it('lists the allowed files in the script', () => {
    expect(RULES).toEqual([
      { dir: 'apps/mcp/src', allowed: ['api.ts', 'auth/jwks.ts'] },
      { dir: 'apps/api/src', allowed: ['lib/clerk-api.ts'] },
      { dir: 'packages/parsers/src', allowed: [] },
      { dir: 'packages/linker/src', allowed: [] },
    ]);
  });

  // protects=AC15: parser and linker code can never make a request (fix-commit extraction stays offline);
  // fails_when=a fetch( or a fetch alias under packages/parsers/src or packages/linker/src passes the lint;
  // no_claim=other request paths (node:http, a fetch passed in as an argument under another name).
  it('fails on any fetch( under packages/parsers/src or packages/linker/src', () => {
    const root = repoWith({
      'packages/parsers/src/fixes.ts': 'export const x = 1;\nawait fetch(u);\n',
      'packages/linker/src/fixes.ts': 'const f = globalThis.fetch;',
      'packages/linker/src/ok.ts': '// fetch(u) in a comment is fine\nexport const y = 2;\n',
    });
    expect(findViolations(root)).toEqual([
      { file: 'packages/parsers/src/fixes.ts', line: 2 },
      { file: 'packages/linker/src/fixes.ts', line: 1 },
    ]);
  });
});
