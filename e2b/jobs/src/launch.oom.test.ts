import { describe, expect, it } from 'vitest';
import { supervise } from './launch.ts';
import { fakeApi, JOB_ID } from './test-support.ts';
import type { Job } from './types.ts';

const job: Job = { id: JOB_ID, kind: 'echo', apiBase: 'https://api.test', hmac: 'secret-job-key' };

// V8 prints "heap out of memory" before a native stack trace that can be longer than the 4 KB stderr tail.
// These run a child that writes the marker, then more than the tail of noise, so only a scan of the whole
// stream finds it.
describe('supervise finds the out-of-memory marker anywhere in stderr', () => {
  it('when a long stack trace follows it', async () => {
    const api = fakeApi();
    const script =
      "process.stderr.write('FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\\n');" +
      "process.stderr.write(' 1: frame\\n'.repeat(2000), () => process.exit(134))";
    await supervise(job, { api, command: process.execPath, args: ['-e', script], env: {}, log: () => {} });
    expect((api.completed[0] as { error: string }).error).toBe(
      'job process exited with code 134 (out of memory)',
    );
  });

  it('when the marker is split across two writes', async () => {
    const api = fakeApi();
    const script =
      "process.stderr.write('JavaScript heap out of ', () => setTimeout(() => process.stderr.write('memory\\n' + 'x'.repeat(9000), () => process.exit(134)), 50))";
    await supervise(job, { api, command: process.execPath, args: ['-e', script], env: {}, log: () => {} });
    expect((api.completed[0] as { error: string }).error).toBe(
      'job process exited with code 134 (out of memory)',
    );
  });

  it('not when no marker was printed', async () => {
    const api = fakeApi();
    const script = "process.stderr.write('x'.repeat(9000), () => process.exit(134))";
    await supervise(job, { api, command: process.execPath, args: ['-e', script], env: {}, log: () => {} });
    expect((api.completed[0] as { error: string }).error).toBe('job process exited with code 134');
  });
});
