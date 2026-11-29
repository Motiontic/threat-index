import { describe, expect, it } from 'vitest';
import { instructions, instructionsFor } from '../src/instructions';
import { enabledTools, TOOL_ORDER, TOOLS } from '../src/tools';
import { toolsHash } from '../src/tools-hash';

const SOFTWARE = [
  'mti_search_software',
  'mti_get_software',
  'mti_stack_add',
  'mti_stack_remove',
  'mti_stack_list',
  'mti_stack_activity',
] as const;

describe('the TOOLS_ENABLED switch', () => {
  it('has 19 names, and the six new ones are disabled stubs', () => {
    expect(TOOL_ORDER).toHaveLength(19);
    expect(TOOL_ORDER.slice(12, 18)).toEqual([...SOFTWARE]);
    for (const n of SOFTWARE) expect(TOOLS[n]).toEqual({ name: n, enabled: false });
  });
  it('lists no software tool with the switch on or off, and the same tools either way', () => {
    for (const env of [{}, { TOOLS_ENABLED: '0' }, { TOOLS_ENABLED: '1' }]) {
      const names = enabledTools(env).map((t) => t.name);
      for (const n of SOFTWARE) expect(names).not.toContain(n);
      expect(names).toHaveLength(12);
    }
  });
  it('a tool with feature "tools" is listed only when the switch is "1", and instructions and hash follow', async () => {
    const fake = {
      name: 'mti_search_software',
      enabled: true,
      feature: 'tools',
      title: 'Search software',
      description: 'Find software.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      outputSchema: { type: 'object', properties: { x: { type: 'string' } }, additionalProperties: false },
      run: async () => ({ ok: true }),
    };
    const original = TOOLS.mti_search_software;
    (TOOLS as Record<string, unknown>).mti_search_software = fake;
    try {
      for (const env of [{}, { TOOLS_ENABLED: '0' }, { TOOLS_ENABLED: 'true' }])
        expect(enabledTools(env).map((t) => t.name)).not.toContain('mti_search_software');
      expect(enabledTools({ TOOLS_ENABLED: '1' }).map((t) => t.name)).toContain('mti_search_software');
      // Plain tools are unaffected by the switch.
      expect(enabledTools({ TOOLS_ENABLED: '1' }).length).toBe(enabledTools({}).length + 1);

      const off = instructions({});
      const on = instructions({ TOOLS_ENABLED: '1' });
      expect(off).not.toContain('mti_search_software');
      expect(on).toContain('- mti_search_software:');
      expect(on).not.toBe(off);
      // Computed once per switch value.
      expect(instructions({ TOOLS_ENABLED: '1' })).toBe(on);
      expect(instructions({ TOOLS_ENABLED: '0' })).toBe(off);
      const hOff = await toolsHash({});
      const hOn = await toolsHash({ TOOLS_ENABLED: '1' });
      expect(hOn).not.toBe(hOff);
      expect(await toolsHash({ TOOLS_ENABLED: '0' })).toBe(hOff);
    } finally {
      (TOOLS as Record<string, unknown>).mti_search_software = original;
    }
  });
  it('the instructions text says software, never tool, for the new lines, and fits with every line', () => {
    const all = instructionsFor(TOOL_ORDER);
    expect(all.length).toBeLessThan(4096);
    for (const n of SOFTWARE) {
      const line = all.split('\n').find((l) => l.startsWith(`- ${n}:`)) as string;
      expect(line).toBeDefined();
      expect(line.slice(n.length + 3)).not.toMatch(/\btool/i);
    }
  });
});
