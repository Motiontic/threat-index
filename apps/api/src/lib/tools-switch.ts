import type { MiddlewareHandler } from 'hono';
import type { AppEnv } from './env';

/** The software registry and My Stack are off unless TOOLS_ENABLED is "1". Checked before auth and everything else. */
export const toolsEnabled: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (c.env.TOOLS_ENABLED !== '1') return c.notFound(); // the app's own handler, so a switched-off route looks like any unknown route
  await next();
};
