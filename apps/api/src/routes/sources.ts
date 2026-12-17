import type { SourceStatus, SourcesResponse } from '@ti/core/api';
import { readSourceSettings } from '@ti/core/settings';
import {
  type HealthJobRow,
  type HealthRunRow,
  healthForAll,
  healthInputs,
  healthSince,
  SOURCE_HEALTH_QUERIES,
} from '@ti/core/source-health';
import { SOURCES } from '@ti/sources/registry';
import { Hono } from 'hono';
import { cachedPublic, guarded } from '../lib/cache';
import type { AppEnv } from '../lib/env';
import { displayFor, type ReadEnv } from '../lib/preview';
import { readRunState } from '../lib/source-runs';

const route = new Hono<AppEnv>();

const SOURCES_TTL = 60;

// Public. `wait` sources are listed as hidden: their name and status show, their data does not.
route.get('/v1/sources', (c) =>
  guarded(c, 'GET /v1/sources', () =>
    cachedPublic(c, SOURCES_TTL, '/v1/sources', async () => {
      const env = c.env as ReadEnv;
      const ids = SOURCES.map((s) => s.id);
      const now = new Date();
      const since = healthSince(now);
      const [display, state, overrides, runs, jobs] = await Promise.all([
        displayFor(env.SETTINGS, ids),
        // lastSuccess and lastRunStatus are the public contract (MCP, docs): all time, runs and jobs.
        readRunState(env.DB_CONTROL),
        // Without the operator's overrides health could call a paused source live: omit health instead.
        readSourceSettings(env.SETTINGS, ids).catch(() => null),
        env.DB_CONTROL.prepare(SOURCE_HEALTH_QUERIES.runs).bind(since).all<HealthRunRow>(),
        env.DB_CONTROL.prepare(SOURCE_HEALTH_QUERIES.jobs).bind(since).all<HealthJobRow>(),
      ]);
      const inputs = healthInputs(runs.results, jobs.results);
      const health = overrides
        ? healthForAll(
            SOURCES.map((s) => ({
              id: s.id,
              cadence: s.cadence,
              licence: s.licence,
              built: Boolean(s.pull),
            })),
            inputs,
            overrides,
            now,
          )
        : new Map<string, never>();
      // The error behind a `failing` state stays on /ops (admin): it can name internal details.
      const sources: SourceStatus[] = SOURCES.map((s) => {
        const out: SourceStatus = {
          id: s.id,
          name: s.name,
          gives: s.gives,
          pattern: s.pattern,
          cadence: s.cadence,
          licence: s.licence,
          display: display.get(s.id) ?? 'hidden',
          credit: s.credit,
        };
        const st = state.get(s.id);
        if (st?.lastSuccess) out.lastSuccess = st.lastSuccess;
        if (st?.lastRunStatus) out.lastRunStatus = st.lastRunStatus;
        const h = health.get(s.id);
        if (h) {
          out.health = h.state;
          out.freshnessTargetHours = Math.round(h.targetMs / 3_600_000);
        }
        return out;
      });
      const body: SourcesResponse = { sources };
      return c.json(body);
    }),
  ),
);

export default route;
