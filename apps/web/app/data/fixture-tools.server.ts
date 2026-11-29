// In-process fakes of the software registry and My Stack routes, in exactly the `@ti/core/tools-api` shapes.
// Three product tools, two packages, one stack with two items and three activity rows. CVE IDs are real; the
// company is the made-up "Example Co." the world fixtures already use. Fixtures mode only.

import { isStackItemId, MAX_STACK_ITEMS, newStackItemId, parseToolId, toolApiPath } from '@ti/core/tools';
import {
  type StackActivityItem,
  type StackActivityResponse,
  StackAddBody,
  type StackItem,
  StackPatchBody,
  type ToolHit,
  type ToolResponse,
  type ToolSearchResponse,
  type ToolThreat,
  type ToolVersionCheckResponse,
  VersionCheckBody,
} from '@ti/core/tools-api';

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const error = (status: number, code: string) => json({ error: code }, status);

const threat = (t: Partial<ToolThreat> & Pick<ToolThreat, 'key' | 'priority'>): ToolThreat => ({
  title: null,
  published: null,
  cvss: null,
  signals: [],
  fixed: [],
  link: 'entry',
  url: null,
  ...t,
});

const LOG4J_THREATS: ToolThreat[] = [
  threat({
    key: 'CVE-2021-44228',
    title: 'Apache Log4j2 JNDI features do not protect against attacker controlled LDAP',
    priority: 'fix_now',
    published: '2021-12-10',
    cvss: 10,
    signals: ['exploited_wild', 'ransomware'],
  }),
];
const LANGFLOW_THREATS: ToolThreat[] = [
  threat({
    key: 'CVE-2025-3248',
    title: 'Langflow code validation endpoint lets an unauthenticated user run code',
    priority: 'fix_now',
    published: '2025-04-07',
    cvss: 9.8,
    signals: ['exploited_wild'],
    fixed: ['1.3.0'],
  }),
];
const EXAMPLE_THREATS: ToolThreat[] = [
  threat({
    key: 'CVE-2024-3094',
    title: 'Malicious code in the xz upstream tarballs',
    priority: 'plan',
    published: '2024-03-29',
    cvss: 10,
  }),
];

const hit = (
  id: string,
  kind: 'product' | 'package',
  name: string,
  vendor: string | null,
  ecosystem: string | null,
  threats: ToolThreat[],
): ToolHit => {
  const counts = { fix_now: 0, fix_soon: 0, plan: 0, note: 0 };
  for (const t of threats) counts[t.priority]++;
  const latest =
    threats
      .map((t) => t.published)
      .filter((p): p is string => p !== null)
      .sort()
      .at(-1) ?? null;
  return { id, kind, name, vendor, ecosystem, counts, latest };
};

interface FixtureTool {
  hit: ToolHit;
  threats: ToolThreat[];
  spellings: string[];
  packages: string[];
  companyKey: string | null;
}

const TOOLS: FixtureTool[] = [
  {
    hit: hit('apache/log4j', 'product', 'Apache Log4j', 'Apache Software Foundation', null, LOG4J_THREATS),
    threats: LOG4J_THREATS,
    spellings: ['cpe:a:apache:log4j', 'cna:apache/log4j2', 'kev:apache/log4j2'],
    packages: ['pkg:maven/org.apache.logging.log4j%3Alog4j-core'],
    companyKey: null,
  },
  {
    hit: hit('langflow/langflow', 'product', 'Langflow', 'Langflow', null, LANGFLOW_THREATS),
    threats: LANGFLOW_THREATS,
    spellings: ['cna:langflow/langflow'],
    packages: ['pkg:pypi/langflow'],
    companyKey: null,
  },
  {
    hit: hit('example/widget-server', 'product', 'Widget Server', 'Example Co.', null, EXAMPLE_THREATS),
    threats: EXAMPLE_THREATS,
    spellings: [],
    packages: [],
    companyKey: 'domain:example.com',
  },
  {
    hit: hit('pkg:pypi/langflow', 'package', 'langflow', null, 'PyPI', LANGFLOW_THREATS),
    threats: LANGFLOW_THREATS,
    spellings: [],
    packages: [],
    companyKey: null,
  },
  {
    hit: hit('pkg:npm/lodash', 'package', 'lodash', null, 'npm', []),
    threats: [],
    spellings: [],
    packages: [],
    companyKey: null,
  },
];
const byId = (id: string): FixtureTool | undefined => TOOLS.find((t) => t.hit.id === id);

const ASOF = '2026-01-01T00:00:00.000Z';

/** `/v1/tools*` (public). Null for any other path. */
export async function fixtureToolsApi(request: Request, url: URL): Promise<Response | null> {
  const path = url.pathname;
  if (!path.startsWith('/v1/tools')) return null;
  if (path === '/v1/tools/version-check') {
    if (request.method !== 'POST') return error(405, 'method_not_allowed');
    let raw: unknown;
    try {
      raw = JSON.parse(await request.text());
    } catch {
      return error(400, 'bad_request');
    }
    const body = VersionCheckBody.safeParse(raw);
    if (!body.success) return error(400, 'bad_request');
    const tool = byId(body.data.tool);
    if (!tool) return error(404, 'unknown_tool');
    const out: ToolVersionCheckResponse = {
      tool: tool.hit.id,
      asked: body.data.version,
      result: 'unknown',
      hits: [],
      asOf: ASOF,
    };
    return json(out);
  }
  if (request.method !== 'GET') return error(405, 'method_not_allowed');
  if (path === '/v1/tools') {
    const q = (url.searchParams.get('q') ?? '').trim().toLowerCase();
    const kind = url.searchParams.get('kind');
    if (kind !== null && kind !== 'product' && kind !== 'package') return error(400, 'bad_request');
    const items = TOOLS.map((t) => t.hit).filter(
      (h) => (!kind || h.kind === kind) && (!q || `${h.name} ${h.vendor ?? ''}`.toLowerCase().includes(q)),
    );
    const out: ToolSearchResponse = { query: q, items, next: null };
    return json(out);
  }
  const m = /^\/v1\/tools\/(?:p\/([^/]+)\/([^/]+)|pkg\/([^/]+)\/([^/]+))$/.exec(path);
  if (!m) return error(404, 'not_found');
  let id: string;
  try {
    id = m[1] !== undefined ? `${m[1]}/${m[2]}` : `pkg:${m[3]}/${m[4]}`;
    if (m[4] !== undefined && decodeURIComponent(m[4]) === '') return error(404, 'unknown_tool');
  } catch {
    return error(400, 'bad_request');
  }
  const tool = parseToolId(id) && toolApiPath(id) === path ? byId(id) : undefined;
  if (!tool) return error(404, 'unknown_tool');
  const out: ToolResponse = {
    tool: {
      ...tool.hit,
      spellings: tool.spellings,
      packages: tool.packages,
      companyKey: tool.companyKey,
    },
    threats: tool.threats,
    next: null,
    breaches: tool.companyKey
      ? [
          {
            companyKey: tool.companyKey,
            name: 'Example Co.',
            notified: '2025-03-10',
            count: 500,
            countUnit: 'state_residents',
          },
        ]
      : [],
    asOf: ASOF,
  };
  return json(out);
}

interface StackState {
  items: Map<string, StackItem>;
}
const stacks = new Map<string, StackState>();

export function resetFixtureStacks(): void {
  stacks.clear();
}

function stackOf(user: string): StackState {
  let s = stacks.get(user);
  if (!s) {
    s = { items: new Map() };
    const seed = (id: string, toolKey: string, version: string) => {
      const tool = byId(toolKey);
      if (!tool) return;
      s?.items.set(id, {
        id,
        tool: tool.hit,
        version: version === '' ? null : version,
        alertsOn: true,
        createdAt: '2026-01-02T00:00:00.000Z',
      });
    };
    seed('fixtureItem00000000001', 'apache/log4j', '2.14.1');
    seed('fixtureItem00000000002', 'pkg:pypi/langflow', '');
    stacks.set(user, s);
  }
  return s;
}

const ACTIVITY: StackActivityItem[] = [
  {
    id: 'new_vuln:CVE-2021-44228',
    at: '2026-01-03T09:00:00.000Z',
    kind: 'new_vuln',
    tool: { id: 'apache/log4j', name: 'Apache Log4j' },
    entity: { key: 'CVE-2021-44228', title: LOG4J_THREATS[0]?.title ?? null, link: 'entry', url: null },
    versionCheck: 'hit',
  },
  {
    id: 'newly_exploited:CVE-2025-3248',
    at: '2026-01-03T08:00:00.000Z',
    kind: 'newly_exploited',
    tool: { id: 'pkg:pypi/langflow', name: 'langflow' },
    entity: { key: 'CVE-2025-3248', title: LANGFLOW_THREATS[0]?.title ?? null, link: 'entry', url: null },
    versionCheck: 'any',
  },
  {
    id: 'breach_notice:domain:example.com@2025-03-04',
    at: '2026-01-02T12:00:00.000Z',
    kind: 'breach_notice',
    tool: { id: 'example/widget-server', name: 'Widget Server' },
    entity: { key: 'domain:example.com@2025-03-04', title: 'Example Co.', link: 'breach', url: null },
    versionCheck: 'any',
  },
];

/** `/v1/me/stack*` for a signed-in fake user. Null for any other path. */
export async function fixtureStackApi(
  request: Request,
  path: string,
  user: string,
): Promise<Response | null> {
  if (path !== '/v1/me/stack' && !path.startsWith('/v1/me/stack/')) return null;
  const s = stackOf(user);
  const method = request.method;
  if (path === '/v1/me/stack') {
    return method === 'GET'
      ? json({ items: [...s.items.values()], limit: MAX_STACK_ITEMS })
      : error(405, 'method_not_allowed');
  }
  if (path === '/v1/me/stack/activity') {
    if (method !== 'GET') return error(405, 'method_not_allowed');
    const out: StackActivityResponse = { items: ACTIVITY, next: null };
    return json(out);
  }
  if (path === '/v1/me/stack/items') {
    if (method !== 'PUT') return error(405, 'method_not_allowed');
    let raw: unknown;
    try {
      raw = JSON.parse(await request.text());
    } catch {
      return error(400, 'bad_request');
    }
    const body = StackAddBody.safeParse(raw);
    if (!body.success) return error(400, 'bad_request');
    const tool = byId(body.data.tool);
    if (!tool) return error(404, 'unknown_tool');
    const version = body.data.version ?? '';
    const existing = [...s.items.values()].find(
      (i) => i.tool.id === tool.hit.id && (i.version ?? '') === version,
    );
    if (!existing && s.items.size >= MAX_STACK_ITEMS) return error(409, 'limit_reached');
    const id = existing?.id ?? newStackItemId();
    const item: StackItem = existing ?? {
      id,
      tool: tool.hit,
      version: version === '' ? null : version,
      alertsOn: body.data.alertsOn !== false,
      createdAt: '2026-01-04T00:00:00.000Z',
    };
    s.items.set(id, item);
    return json(item);
  }
  const itemId = /^\/v1\/me\/stack\/items\/([^/]+)$/.exec(path)?.[1];
  if (itemId === undefined) return error(404, 'not_found');
  const id = decodeURIComponent(itemId);
  const item = isStackItemId(id) ? s.items.get(id) : undefined;
  if (!item) return error(404, 'not_found');
  if (method === 'DELETE') {
    s.items.delete(id);
    return json({ deleted: true });
  }
  if (method === 'PATCH') {
    let raw: unknown;
    try {
      raw = JSON.parse(await request.text());
    } catch {
      return error(400, 'bad_request');
    }
    const body = StackPatchBody.safeParse(raw);
    if (!body.success) return error(400, 'bad_request');
    const next = { ...item, alertsOn: body.data.alertsOn };
    s.items.set(id, next);
    return json(next);
  }
  return error(405, 'method_not_allowed');
}
