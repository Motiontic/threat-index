import { enabledTools, type ToolSwitches, toolsOn } from './tools';
import { HINTS } from './tools/shared';

const toolsHashMemo = new Map<boolean, string>();

/** First 12 hex characters of SHA-256 over the tool definitions. Computed once per isolate and switch value. */
export async function toolsHash(env: ToolSwitches): Promise<string> {
  const on = toolsOn(env);
  const memo = toolsHashMemo.get(on);
  if (memo) return memo;
  const defs = enabledTools(env).map((t) => ({
    name: t.name,
    title: t.title,
    description: t.description,
    inputSchema: t.inputSchema,
    outputSchema: t.outputSchema,
    hints: { ...HINTS, ...t.hints },
    scope: t.scope ?? 'mti:read',
  }));
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(defs)));
  const hash = [...new Uint8Array(d)]
    .slice(0, 6)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  toolsHashMemo.set(on, hash);
  return hash;
}
