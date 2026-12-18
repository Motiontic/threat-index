import { beforeEach, describe, expect, it } from 'vitest';
import { defaultDeps } from '../src/deps';
import { runStep } from '../src/step';
import { E, getRun, mkDeps, msgBody, reset, result } from './helpers';

/**
 * The collector's in-Worker write path derives fix_commits from the fix_refs it writes, as the loader's chunks do.
 * Staging, 19 Dec 2026: 872 of github-repo-advisories' 1,078 fix_refs had no fix_commits row, because the step wrote
 * fix_refs with the plain writer and only the loader derived.
 */

const REPO = 'https://github.com/o/r';
const SHA = 'a'.repeat(40);

beforeEach(async () => {
  await reset();
  await E.DB_ADVISORIES.prepare('DELETE FROM fix_refs').run();
  await E.DB_ADVISORIES.prepare('DELETE FROM fix_commits').run();
});

describe('runStep: fix_refs become fix_commits', () => {
  // protects=the 19 Dec staging bug; fails_when=the step's real writer writes fix_refs without deriving;
  // no_claim=grading (packages/core fix-commits tests) or the loader path (apps/loader/test/fix-commits).
  it('a step that writes fix_refs with the real writer leaves the derived fix_commits row', async () => {
    const real = defaultDeps(E);
    const deps = mkDeps({
      loadParser: async () => ({ parse: () => [{ key: 'CVE-2026-1' } as never] }),
      link: async () => ({
        rows: [
          {
            table: 'fix_refs',
            op: 'upsert',
            row: {
              source: 'github-repo-advisories',
              source_id: 'GHSA-aaaa-bbbb-cccc',
              repo: REPO,
              ref: SHA,
              vuln_key: 'CVE-2026-1',
              kind: 'ref_fix',
              ecosystem: 'npm',
              published: '2026-11-01T00:00:00Z',
              record_modified: '2026-11-02T00:00:00Z',
            },
          },
        ],
        docs: [],
        skipped: 0,
      }),
      writeParts: real.writeParts,
      patternFor: () => ({ check: async () => 'changed', fetch: async () => result() }),
    });
    const body = msgBody('cisa-kev');
    expect(await runStep(body, 1, E, deps)).toEqual({ ack: true, status: 'ok' });
    expect((await getRun(body.runId))?.status).toBe('ok');
    const rows = (
      await E.DB_ADVISORIES.prepare('SELECT vuln_key, repo, ref, confidence FROM fix_commits').all<
        Record<string, unknown>
      >()
    ).results;
    expect(rows).toEqual([{ vuln_key: 'CVE-2026-1', repo: REPO, ref: SHA, confidence: 'medium' }]);
    expect(deps.logs.join('\n')).toContain('"msg":"fix commits derived"');
  });
});
