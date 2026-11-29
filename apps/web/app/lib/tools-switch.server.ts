import { env } from 'cloudflare:workers';
import { data } from 'react-router';

/** The software registry and My Stack pages are 404 unless TOOLS_ENABLED is "1". Call first in every loader. */
export function requireToolsEnabled(): void {
  if (env.TOOLS_ENABLED !== '1') throw data(null, { status: 404 });
}
