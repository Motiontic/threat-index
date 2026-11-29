import { McpServer } from '@modelcontextprotocol/server';
import { CfWorkerJsonSchemaValidator } from '@modelcontextprotocol/server/validators/cf-worker';
import type { McpIdentity } from '@ti/core/mcp-user';
import { SERVER_INFO, TOOLS_LIST_CACHE } from './config';
import type { Env } from './env';
import { register as registerApps } from './ext/apps';
import { register as registerListen } from './ext/listen';
import { register as registerSkills, skillCatalog } from './ext/skills';
import { register as registerTasks, capability as tasksCapability } from './ext/tasks';
import { register as registerUploads } from './ext/uploads';
import { MAX_CHECK_INPUT_ELEMENTS } from './http/body';
import { instructions } from './instructions';
import { enabledTools, type ToolName } from './tools';
import { registerTool, type ToolErrorCode } from './tools/shared';

export interface CallStats {
  tool?: string;
  nIn?: number;
  nOut?: number;
  toolError?: ToolErrorCode;
  ecosystems?: string;
}
export interface CallDeps {
  env: Env;
  identity: McpIdentity;
  requestId: string;
  signal: AbortSignal;
  stats: CallStats;
  now: () => Date;
}
export type { ToolName };

/** A fresh server for one request. Nothing here outlives it. */
export async function buildServer(deps: CallDeps): Promise<McpServer> {
  const catalog = await skillCatalog();
  const server = new McpServer(SERVER_INFO, {
    instructions: instructions(deps.env),
    capabilities: { tools: { listChanged: false }, extensions: { ...tasksCapability() } },
    cacheHints: { 'tools/list': TOOLS_LIST_CACHE },
    jsonSchemaValidator: new CfWorkerJsonSchemaValidator({ draft: '2020-12' }),
    maxToolInputElements: MAX_CHECK_INPUT_ELEMENTS,
    // Elicitation is for 2026-07-28 requests that declared it. Never fulfilled for a 2025-era connection.
    inputRequired: { legacyShim: false },
  });
  for (const def of enabledTools(deps.env)) registerTool(server, def, deps);
  registerSkills(server, catalog);
  registerTasks();
  registerListen();
  registerApps();
  registerUploads();
  return server;
}
