// Gives each test file its own temp directory (os.tmpdir() reads TMPDIR on every call).
// Test files run at the same time in separate worker processes; with one shared temp directory, a test
// that checks it left no `job-*` scratch directory behind also sees the ones another file's job is using
// at that moment (load-shapes "archive first load" failed that way on Witness, MTI-3).
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll } from 'vitest';

// A worker process runs several files in turn: always start from the original temp directory.
process.env.TI_TEST_TMPDIR_BASE ??= tmpdir();
const dir = mkdtempSync(join(process.env.TI_TEST_TMPDIR_BASE, 'vitest-'));
process.env.TMPDIR = dir;

afterAll(() => {
  process.env.TMPDIR = process.env.TI_TEST_TMPDIR_BASE;
  rmSync(dir, { recursive: true, force: true });
});
