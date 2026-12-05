import type { JobDeps } from '../types.ts';

export const EGRESS_PROBE = 'https://1.1.1.1/';
/** For jobs that may reach a host besides the API: GitHub must stay unreachable too. */
export const GITHUB_PROBE = 'https://github.com/';
const EGRESS_TIMEOUT_MS = 5000;

/**
 * Fetches each probe URL (default `https://1.1.1.1/`). An answer of any kind from any of them means the sandbox
 * is not restricted as it should be, and the job stops with `<job>: egress not restricted`.
 */
export async function checkEgress(
  job: string,
  jobDeps: JobDeps,
  probes: readonly string[] = [EGRESS_PROBE],
): Promise<void> {
  const doFetch = jobDeps.fetch ?? fetch;
  for (const probe of probes) {
    let reached = false;
    try {
      await doFetch(probe, { signal: AbortSignal.timeout(EGRESS_TIMEOUT_MS) });
      reached = true;
    } catch {
      /* blocked, as it should be */
    }
    if (reached) throw new Error(`${job}: egress not restricted (${new URL(probe).host} answered)`);
  }
}
