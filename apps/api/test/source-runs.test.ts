import { describe, expect, it } from 'vitest';
import { jobStatusAsRun, mergeRunState } from '../src/lib/source-runs';

describe('mergeRunState', () => {
  it('counts a completed job as a success, and takes the newer of run and job', () => {
    const state = mergeRunState({
      runSuccess: [{ source_id: 'osv', last_success: '2026-12-10T00:00:00Z' }],
      runLatest: [
        { source_id: 'osv', status: 'heavy', started: '2026-12-16T21:00:00Z' },
        { source_id: 'epss', status: 'skipped', started: '2026-12-16T14:46:45Z' },
        { source_id: 'nvd', status: 'ok', started: '2026-12-17T00:00:00Z' },
      ],
      jobSuccess: [
        { source_id: 'osv', last_success: '2026-12-16T21:04:57Z' },
        { source_id: 'epss', last_success: '2026-12-17T14:50:00Z' },
      ],
      jobLatest: [
        { source_id: 'osv', status: 'complete', created: '2026-12-16T21:00:08Z' },
        { source_id: 'epss', status: 'complete', created: '2026-12-17T14:45:34Z' },
      ],
    });
    expect(state.get('osv')).toEqual({ lastSuccess: '2026-12-16T21:04:57Z', lastRunStatus: 'ok' });
    expect(state.get('epss')).toEqual({ lastSuccess: '2026-12-17T14:50:00Z', lastRunStatus: 'ok' });
    expect(state.get('nvd')).toEqual({ lastRunStatus: 'ok' });
  });

  it('keeps a newer failed run over an older completed job', () => {
    const state = mergeRunState({
      runSuccess: [],
      runLatest: [{ source_id: 'x', status: 'failed', started: '2026-12-17T00:00:00Z' }],
      jobSuccess: [{ source_id: 'x', last_success: '2026-12-16T00:00:00Z' }],
      jobLatest: [{ source_id: 'x', status: 'complete', created: '2026-12-15T23:00:00Z' }],
    });
    expect(state.get('x')).toEqual({ lastSuccess: '2026-12-16T00:00:00Z', lastRunStatus: 'failed' });
  });

  it('maps job statuses', () => {
    expect(['complete', 'queued', 'starting', 'running', 'failed'].map(jobStatusAsRun)).toEqual([
      'ok',
      'running',
      'running',
      'running',
      'failed',
    ]);
  });
});
