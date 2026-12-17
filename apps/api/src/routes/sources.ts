import type { SourceStatus, SourcesResponse } from '@ti/core/api';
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
      const [display, state] = await Promise.all([
        displayFor(
          env.SETTINGS,
          SOURCES.map((s) => s.id),
        ),
        readRunState(env.DB_CONTROL),
      ]);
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
        return out;
      });
      const body: SourcesResponse = { sources };
      return c.json(body);
    }),
  ),
);

export default route;
