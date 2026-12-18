// The cursor a feed first load leaves behind: the time its feed was built, checked by ti-api.

const FEED_AGE_MS = 30 * 24 * 60 * 60 * 1000;
const FEED_SKEW_MS = 10 * 60 * 1000;
const FEED_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/** A feed first load's build time, if it is a UTC ISO instant no later than now and no older than 30 days. */
export function feedBuiltAt(value: string, nowMs: number): string | null {
  if (!FEED_ISO.test(value)) return null;
  const t = Date.parse(value);
  if (Number.isNaN(t) || t > nowMs + FEED_SKEW_MS || t < nowMs - FEED_AGE_MS) return null;
  return new Date(Math.min(t, nowMs)).toISOString();
}
