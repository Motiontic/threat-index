import { Hono } from 'hono';
import type { AppEnv } from '../lib/env';
import { notImplemented } from '../lib/not-implemented';
import { toolsEnabled } from '../lib/tools-switch';

/**
 * The software registry (stub). Public and rate-limited like search (the /v1/* limiter). Switch off: 404;
 * on: 501 until the registry lands. A version is never sent in a URL, so the version check is a POST.
 */
const route = new Hono<AppEnv>();

route.get('/v1/tools', toolsEnabled, notImplemented);
route.get('/v1/tools/p/:vendor/:product', toolsEnabled, notImplemented);
route.get('/v1/tools/pkg/:type/:name', toolsEnabled, notImplemented);
route.post('/v1/tools/version-check', toolsEnabled, notImplemented);

export default route;
