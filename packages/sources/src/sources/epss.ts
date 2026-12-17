import { src } from '../define';

// Loaded by the daily `epss-diff` E2B job (apps/collector/src/daily-jobs.ts), never by a collector step:
// `loadedBy: 'daily-job'` keeps the planner from queueing a step that could only be skipped.
export default src('epss', 'EPSS', 'Daily chance of exploitation', 'since', 'daily', 'ask', {
  heavy: true,
  loadedBy: 'daily-job',
  credit: 'Source: EPSS (FIRST)',
});
