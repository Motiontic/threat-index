import { tool as mti_check_packages } from './mti_check_packages';
import { tool as mti_check_sbom } from './mti_check_sbom';
import { tool as mti_deep_query } from './mti_deep_query';
import { tool as mti_find_fixes } from './mti_find_fixes';
import { tool as mti_get_entry } from './mti_get_entry';
import { tool as mti_get_software } from './mti_get_software';
import { tool as mti_get_technique } from './mti_get_technique';
import { tool as mti_latest_threats } from './mti_latest_threats';
import { tool as mti_list_sources } from './mti_list_sources';
import { tool as mti_search } from './mti_search';
import { tool as mti_search_breaches } from './mti_search_breaches';
import { tool as mti_search_incidents } from './mti_search_incidents';
import { tool as mti_search_software } from './mti_search_software';
import { tool as mti_stack_activity } from './mti_stack_activity';
import { tool as mti_stack_add } from './mti_stack_add';
import { tool as mti_stack_list } from './mti_stack_list';
import { tool as mti_stack_remove } from './mti_stack_remove';
import { tool as mti_watch_add } from './mti_watch_add';
import { tool as mti_watch_list } from './mti_watch_list';
import { tool as mti_watch_remove } from './mti_watch_remove';
import type { ToolDef } from './shared';

/** The fixed order tools are listed in. A tool is enabled by its own change, which flips `enabled` in its file. */
export const TOOL_ORDER = [
  'mti_check_packages',
  'mti_check_sbom',
  'mti_get_entry',
  'mti_search',
  'mti_latest_threats',
  'mti_search_breaches',
  'mti_search_incidents',
  'mti_get_technique',
  'mti_list_sources',
  'mti_watch_add',
  'mti_watch_remove',
  'mti_watch_list',
  'mti_search_software',
  'mti_get_software',
  'mti_stack_add',
  'mti_stack_remove',
  'mti_stack_list',
  'mti_stack_activity',
  'mti_deep_query',
  'mti_find_fixes',
] as const;
export type ToolName = (typeof TOOL_ORDER)[number];

type Stub = { readonly name: ToolName; readonly enabled: false };
export const TOOLS: Record<ToolName, ToolDef<never> | Stub> = {
  mti_check_packages,
  mti_check_sbom,
  mti_get_entry,
  mti_search,
  mti_latest_threats,
  mti_search_breaches,
  mti_search_incidents,
  mti_get_technique,
  mti_list_sources,
  mti_watch_add,
  mti_watch_remove,
  mti_watch_list,
  mti_search_software,
  mti_get_software,
  mti_stack_add,
  mti_stack_remove,
  mti_stack_list,
  mti_stack_activity,
  mti_deep_query,
  mti_find_fixes,
};

/** The one on/off switch the tools above can depend on. */
export interface ToolSwitches {
  TOOLS_ENABLED?: string;
}

/** True when the software registry and My Stack tools are switched on in this deploy. */
export const toolsOn = (env: ToolSwitches): boolean => env.TOOLS_ENABLED === '1';

/** Enabled tools in the fixed order. A tool with a `feature` is left out unless its switch is on. */
export function enabledTools(env: ToolSwitches): ToolDef<never>[] {
  const out: ToolDef<never>[] = [];
  for (const name of TOOL_ORDER) {
    const t = TOOLS[name];
    if (!t.enabled) continue;
    if (t.feature === 'tools' && !toolsOn(env)) continue;
    out.push(t);
  }
  return out;
}
