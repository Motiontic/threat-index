import { Hono } from 'hono';
import { noStore } from '../lib/account';
import { requireUser } from '../lib/auth';
import type { AppEnv } from '../lib/env';
import { notImplemented } from '../lib/not-implemented';
import { toolsEnabled } from '../lib/tools-switch';

/**
 * My Stack (stub). Order of checks: switch off → 404, signed out → 401, then 501 until it lands.
 * Every answer is private and no-store: a stack says what a person runs.
 */
const route = new Hono<AppEnv>();

route.get('/v1/me/stack', toolsEnabled, requireUser, noStore, notImplemented);
route.put('/v1/me/stack/items', toolsEnabled, requireUser, noStore, notImplemented);
route.patch('/v1/me/stack/items/:id', toolsEnabled, requireUser, noStore, notImplemented);
route.delete('/v1/me/stack/items/:id', toolsEnabled, requireUser, noStore, notImplemented);
route.get('/v1/me/stack/activity', toolsEnabled, requireUser, noStore, notImplemented);

export default route;
