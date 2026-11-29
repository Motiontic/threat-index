/** API contracts for the software registry and My Stack (`/v1/tools/*`, `/v1/me/stack/*`). Types and request schemas only. */
import { z } from 'zod';
import type { ChangeKind } from './changes';
import type { MatchSignal, Priority } from './packages';
import { validVersionText } from './packages';

export type ToolKind = 'product' | 'package';
export interface ToolHit {
  id: string; // tool ID
  kind: ToolKind;
  name: string;
  vendor: string | null; // null for packages
  ecosystem: string | null; // canonical OSV name ('PyPI', 'crates.io'); null for products
  counts: Record<Priority, number>; // distinct vulnerabilities per priority
  latest: string | null; // newest published date
}
export interface ToolSearchResponse {
  query: string;
  items: ToolHit[];
  next: string | null;
}
export interface ToolThreat {
  key: string; // vuln key
  title: string | null;
  priority: Priority;
  published: string | null;
  cvss: number | null;
  signals: MatchSignal[];
  fixed: string[]; // fixed versions, packages only; [] for products
  link: 'entry' | 'outside'; // 'entry' when MTI has a page for it
  url: string | null; // the outside link when link = 'outside'
}
export interface ToolBreach {
  companyKey: string;
  name: string;
  notified: string | null;
  count: number | null;
  countUnit: string | null;
}
export interface ToolResponse {
  tool: ToolHit & { spellings: string[]; packages: string[]; companyKey: string | null };
  threats: ToolThreat[]; // highest priority first, then newest
  next: string | null;
  breaches: ToolBreach[]; // at most 10, newest first; [] when no company is linked
  asOf: string;
}
export interface ToolVersionCheckResponse {
  tool: string;
  asked: string;
  result: 'hit' | 'clear' | 'unknown';
  hits: ToolThreat[]; // at most 50
  asOf: string;
}
export interface StackItem {
  id: string; // stack_items.id (opaque, random)
  tool: ToolHit;
  version: string | null;
  alertsOn: boolean;
  createdAt: string;
}
export interface StackListResponse {
  items: StackItem[];
  limit: number;
}
export interface StackActivityItem {
  id: string; // changes.id
  at: string;
  kind: ChangeKind;
  tool: { id: string; name: string };
  entity: { key: string; title: string | null; link: 'entry' | 'outside' | 'breach'; url: string | null };
  versionCheck: 'any' | 'hit' | 'unknown';
}
export interface StackActivityResponse {
  items: StackActivityItem[];
  next: string | null;
}

const toolId = z.string().min(1).max(256);
const versionText = z
  .string()
  .max(64)
  .refine((v) => validVersionText(v), 'bad version');

export const VersionCheckBody = z.strictObject({ tool: toolId, version: versionText });
export const StackAddBody = z.strictObject({
  tool: toolId,
  version: versionText.optional(),
  alertsOn: z.boolean().optional(),
});
export const StackPatchBody = z.strictObject({ alertsOn: z.boolean() });
export type VersionCheckBodyT = z.infer<typeof VersionCheckBody>;
export type StackAddBodyT = z.infer<typeof StackAddBody>;
export type StackPatchBodyT = z.infer<typeof StackPatchBody>;

/** Error codes the registry and stack routes use, by situation. */
export const TOOL_ERRORS = {
  switchOff: { status: 404, code: 'not_found' },
  signedOut: { status: 401, code: 'sign_in_required' },
  badRequest: { status: 400, code: 'bad_request' },
  unknownTool: { status: 404, code: 'unknown_tool' },
  stackFull: { status: 409, code: 'limit_reached' },
  noItem: { status: 404, code: 'not_found' },
  mcpAlertsOff: { status: 403, code: 'not_allowed_for_mcp' },
  removalLimit: { status: 429, code: 'removal_limit' },
  notImplemented: { status: 501, code: 'not_implemented' },
} as const;
