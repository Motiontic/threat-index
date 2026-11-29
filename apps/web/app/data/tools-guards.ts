// Guards for the software registry and My Stack answers. Like guards.ts: each checks every field the pages use
// (a missing or wrongly typed one throws `GuardError`) and COPIES those fields into a new object.
import { CHANGE_KINDS } from '@ti/core/changes';
import type { MatchSignal, Priority } from '@ti/core/packages';
import { isStackItemId } from '@ti/core/tools';
import type {
  StackActivityItem,
  StackActivityResponse,
  StackItem,
  StackListResponse,
  ToolBreach,
  ToolHit,
  ToolResponse,
  ToolSearchResponse,
  ToolThreat,
  ToolVersionCheckResponse,
} from '@ti/core/tools-api';
import { arr, bool, GuardError, num, type Obj, obj, str } from './guards';
import type { ToolMoved } from './tools-types';

const PRIORITIES: readonly string[] = ['fix_now', 'fix_soon', 'plan', 'note'];
const SIGNALS: readonly string[] = ['malicious', 'exploited_wild', 'ransomware', 'public_exploit', 'poc'];

/** A string or an explicit null. A missing key is refused. */
function nstr(o: Obj, key: string, what: string): string | null {
  const v = o[key];
  if (v === null) return null;
  if (typeof v !== 'string') throw new GuardError(`${what}.${key}: not a string or null`);
  return v;
}
function nnum(o: Obj, key: string, what: string): number | null {
  const v = o[key];
  if (v === null) return null;
  if (typeof v !== 'number' || !Number.isFinite(v))
    throw new GuardError(`${what}.${key}: not a number or null`);
  return v;
}
function oneOf<T extends string>(o: Obj, key: string, what: string, allowed: readonly string[]): T {
  const v = str(o, key, what);
  if (!allowed.includes(v)) throw new GuardError(`${what}.${key}: unknown value`);
  return v as T;
}
function strings(o: Obj, key: string, what: string): string[] {
  return arr(o, key, what).map((s) => {
    if (typeof s !== 'string') throw new GuardError(`${what}.${key}: not strings`);
    return s;
  });
}

export function guardToolHit(value: unknown): ToolHit {
  const o = obj(value, 'tool');
  const c = obj(o.counts, 'tool.counts');
  return {
    id: str(o, 'id', 'tool'),
    kind: oneOf(o, 'kind', 'tool', ['product', 'package']),
    name: str(o, 'name', 'tool'),
    vendor: nstr(o, 'vendor', 'tool'),
    ecosystem: nstr(o, 'ecosystem', 'tool'),
    counts: {
      fix_now: num(c, 'fix_now', 'tool.counts'),
      fix_soon: num(c, 'fix_soon', 'tool.counts'),
      plan: num(c, 'plan', 'tool.counts'),
      note: num(c, 'note', 'tool.counts'),
    },
    latest: nstr(o, 'latest', 'tool'),
  };
}

export function guardToolSearch(value: unknown): ToolSearchResponse {
  const o = obj(value, 'tool search');
  return {
    query: str(o, 'query', 'tool search'),
    items: arr(o, 'items', 'tool search').map(guardToolHit),
    next: nstr(o, 'next', 'tool search'),
  };
}

export function guardToolThreat(value: unknown): ToolThreat {
  const o = obj(value, 'threat');
  return {
    key: str(o, 'key', 'threat'),
    title: nstr(o, 'title', 'threat'),
    priority: oneOf<Priority>(o, 'priority', 'threat', PRIORITIES),
    published: nstr(o, 'published', 'threat'),
    cvss: nnum(o, 'cvss', 'threat'),
    signals: arr(o, 'signals', 'threat').map((s) => {
      if (typeof s !== 'string' || !SIGNALS.includes(s))
        throw new GuardError('threat.signals: unknown signal');
      return s as MatchSignal;
    }),
    fixed: strings(o, 'fixed', 'threat'),
    link: oneOf(o, 'link', 'threat', ['entry', 'outside']),
    url: nstr(o, 'url', 'threat'),
  };
}

function guardBreach(value: unknown): ToolBreach {
  const o = obj(value, 'breach');
  return {
    companyKey: str(o, 'companyKey', 'breach'),
    name: str(o, 'name', 'breach'),
    notified: nstr(o, 'notified', 'breach'),
    count: nnum(o, 'count', 'breach'),
    countUnit: nstr(o, 'countUnit', 'breach'),
  };
}

export function guardTool(value: unknown): ToolResponse {
  const o = obj(value, 'tool response');
  const t = obj(o.tool, 'tool response.tool');
  return {
    tool: {
      ...guardToolHit(t),
      spellings: strings(t, 'spellings', 'tool'),
      packages: strings(t, 'packages', 'tool'),
      companyKey: nstr(t, 'companyKey', 'tool'),
    },
    threats: arr(o, 'threats', 'tool response').map(guardToolThreat),
    next: nstr(o, 'next', 'tool response'),
    breaches: arr(o, 'breaches', 'tool response').map(guardBreach),
    asOf: str(o, 'asOf', 'tool response'),
  };
}

const MOVED_PATH = /^\/tools\/(?:p\/[a-z0-9.-]+\/[a-z0-9.-]+|pkg\/[a-z]+\/[A-Za-z0-9._~%!'()*-]+)$/;

/** The page data, or `{ movedTo }` when `api.server.ts` saw a 301 (it passes the page path it mapped from `Location`). */
export function guardToolPage(value: unknown): ToolResponse | ToolMoved {
  const o = obj(value, 'tool response');
  if (typeof o.movedTo === 'string') {
    if (!MOVED_PATH.test(o.movedTo)) throw new GuardError('tool response.movedTo: not a tool page');
    return { movedTo: o.movedTo };
  }
  return guardTool(o);
}

export function guardVersionCheck(value: unknown): ToolVersionCheckResponse {
  const o = obj(value, 'version check');
  return {
    tool: str(o, 'tool', 'version check'),
    asked: str(o, 'asked', 'version check'),
    result: oneOf(o, 'result', 'version check', ['hit', 'clear', 'unknown']),
    hits: arr(o, 'hits', 'version check').map(guardToolThreat),
    asOf: str(o, 'asOf', 'version check'),
  };
}

export function guardStackItem(value: unknown): StackItem {
  const o = obj(value, 'stack item');
  const id = str(o, 'id', 'stack item');
  if (!isStackItemId(id)) throw new GuardError('stack item.id: not a stack item id');
  return {
    id,
    tool: guardToolHit(o.tool),
    version: nstr(o, 'version', 'stack item'),
    alertsOn: bool(o, 'alertsOn', 'stack item'),
    createdAt: str(o, 'createdAt', 'stack item'),
  };
}

export function guardStackList(value: unknown): StackListResponse {
  const o = obj(value, 'stack list');
  return { items: arr(o, 'items', 'stack list').map(guardStackItem), limit: num(o, 'limit', 'stack list') };
}

function guardActivityItem(value: unknown): StackActivityItem {
  const o = obj(value, 'activity');
  const tool = obj(o.tool, 'activity.tool');
  const entity = obj(o.entity, 'activity.entity');
  return {
    id: str(o, 'id', 'activity'),
    at: str(o, 'at', 'activity'),
    kind: oneOf(o, 'kind', 'activity', CHANGE_KINDS),
    tool: { id: str(tool, 'id', 'activity.tool'), name: str(tool, 'name', 'activity.tool') },
    entity: {
      key: str(entity, 'key', 'activity.entity'),
      title: nstr(entity, 'title', 'activity.entity'),
      link: oneOf(entity, 'link', 'activity.entity', ['entry', 'outside', 'breach']),
      url: nstr(entity, 'url', 'activity.entity'),
    },
    versionCheck: oneOf(o, 'versionCheck', 'activity', ['any', 'hit', 'unknown']),
  };
}

export function guardStackActivity(value: unknown): StackActivityResponse {
  const o = obj(value, 'activity list');
  return {
    items: arr(o, 'items', 'activity list').map(guardActivityItem),
    next: nstr(o, 'next', 'activity list'),
  };
}
