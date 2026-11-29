/** ti-notify bindings. See docs/IMPLEMENTATION_PLAN.md §10. */
export interface Env {
  DB_SIGNALS: D1Database;
  DB_USERS: D1Database;
  DB_VULNS: D1Database;
  /** Read for package-advisory matching. */
  DB_ADVISORIES: D1Database;
  DB_WORLD: D1Database;
  EMAIL_FROM: string;
  APP_BASE: string;
  API_BASE: string;
  UNSUBSCRIBE_SECRET: string;
  RESEND_API_KEY?: string;
  /** "1" turns on the software registry and My Stack (a var). Nothing reads it yet. */
  TOOLS_ENABLED?: string;
}

export type NotifyMessage = { kind: 'run-finished'; at: number };

/** Replaceable in tests. */
export interface Deps {
  fetch: typeof fetch;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
}
