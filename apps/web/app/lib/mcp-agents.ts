// /docs/mcp/agents: how to connect each coding agent to MTI's MCP server. Researched from each vendor's
// documentation (linked per agent) in November 2026. `tested` marks the agents MTI has signed in with itself.
//
// Sign-in methods. MTI's sign-in (Clerk) accepts clients that identify themselves with a client ID metadata
// document, and one pre-registered public app ("MTI for coding agents", its ID in the MCP_CLIENT_ID var). It
// does not accept automatic client registration. Agents that need it connect through the mcp-remote bridge,
// using the sign-in file this site serves at /oauth/mcp-remote-client.json.

export type SignIn = 'own' | 'client-id' | 'bridge' | 'unknown' | 'none';

export const SIGN_IN_LABEL: Record<SignIn, string> = {
  own: 'Signs in on its own',
  'client-id': 'Uses MTI’s client ID',
  bridge: 'Through the bridge',
  unknown: 'Not confirmed',
  none: 'Cannot connect yet',
};

export const SIGN_IN_MEANS: Record<SignIn, string> = {
  own: 'Add the address and sign in. Nothing else to set.',
  'client-id': 'Add the address with MTI’s client ID, then sign in.',
  bridge:
    'The agent cannot sign in to MTI itself. Run the mcp-remote bridge, which signs in for it (Node.js needed).',
  unknown: 'Its documentation does not say how it signs in. Try it; if sign-in fails, use the bridge.',
  none: 'The agent does not support servers that need a sign-in.',
};

export type AgentGroup = 'terminal' | 'editor' | 'app';

export const GROUP_TITLE: Record<AgentGroup, string> = {
  terminal: 'Terminal agents',
  editor: 'Editors and IDEs',
  app: 'Chat apps and cloud agents',
};

export interface DocsCtx {
  /** The MCP address, e.g. https://mti.motiontic.com/mcp. */
  url: string;
  /** MTI's public client ID for agents that need one; null when this site has none configured. */
  clientId: string | null;
  /** The bridge's sign-in file, e.g. https://mti.motiontic.com/oauth/mcp-remote-client.json. */
  bridgeDoc: string;
}

export type Step = { text: string; code?: string };

export interface AgentDoc {
  id: string;
  name: string;
  group: AgentGroup;
  signIn: SignIn;
  /** MTI signed in with this agent and ran a check. */
  tested?: boolean;
  steps: (ctx: DocsCtx) => Step[];
  notes?: string[];
  docs: string;
}

export const BRIDGE_VERSION = '0.17.2';
export const BRIDGE_PORT = 3334;

/** The mcp-remote arguments, for agents that run a local command. */
export function bridgeArgs(ctx: DocsCtx): string[] {
  return [
    '-y',
    `mcp-remote@${BRIDGE_VERSION}`,
    ctx.url,
    String(BRIDGE_PORT),
    '--transport',
    'http-only',
    '--client-metadata-url',
    ctx.bridgeDoc,
  ];
}

/** The bridge as a one-line shell command. */
export function bridgeCommand(ctx: DocsCtx): string {
  return `npx ${bridgeArgs(ctx).join(' ')}`;
}

const json = (v: unknown) => JSON.stringify(v, null, 2);
const CLIENT_ID_MISSING = '(MTI’s client ID is not set on this site)';
const cid = (ctx: DocsCtx) => ctx.clientId ?? CLIENT_ID_MISSING;
const SCOPES = ['mti:read', 'mti:watch', 'offline_access'];

/** `{ "mcpServers": { "mti": … } }` for a stdio bridge entry. */
const bridgeEntry = (ctx: DocsCtx, key = 'mcpServers', extra: Record<string, unknown> = {}) =>
  json({ [key]: { mti: { ...extra, command: 'npx', args: bridgeArgs(ctx) } } });

export const AGENTS: readonly AgentDoc[] = [
  // Terminal agents
  {
    id: 'claude-code',
    name: 'Claude Code',
    group: 'terminal',
    signIn: 'own',
    tested: true,
    steps: (c) => [
      {
        text: 'Add MTI for every project:',
        code: `claude mcp add --transport http --scope user mti ${c.url}`,
      },
      { text: 'In Claude Code, run /mcp, choose mti and sign in. Or run:', code: 'claude mcp login mti' },
    ],
    notes: [
      'Claude Code gets the two MTI skills, /mti:safe-install and /mti:are-we-affected, from the server.',
      'Sign in from an interactive session: a one-shot `claude -p` run cannot open the sign-in.',
    ],
    docs: 'https://code.claude.com/docs/en/mcp',
  },
  {
    id: 'codex',
    name: 'OpenAI Codex (CLI and IDE extension)',
    group: 'terminal',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Add the server, then sign in:',
        code: `codex mcp add mti --url ${c.url}\ncodex mcp login mti`,
      },
      {
        text: 'Or add it to ~/.codex/config.toml, which the IDE extension shares (then choose Authenticate in the extension’s MCP settings):',
        code: `[mcp_servers.mti]\nurl = "${c.url}"`,
      },
    ],
    notes: ['Codex does not load MCP prompts or skills yet, so ask in plain words.'],
    docs: 'https://developers.openai.com/codex/mcp',
  },
  {
    id: 'copilot-cli',
    name: 'GitHub Copilot CLI',
    group: 'terminal',
    signIn: 'own',
    steps: (c) => [
      { text: 'Add the server:', code: `copilot mcp add --transport http mti ${c.url}` },
      { text: 'In a Copilot session, sign in:', code: '/mcp auth mti' },
    ],
    docs: 'https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers',
  },
  {
    id: 'gemini-cli',
    name: 'Gemini CLI',
    group: 'terminal',
    signIn: 'client-id',
    steps: (c) => [
      {
        text: 'Add MTI to ~/.gemini/settings.json with MTI’s client ID and this exact sign-in address:',
        code: json({
          mcpServers: {
            mti: {
              httpUrl: c.url,
              oauth: {
                enabled: true,
                clientId: cid(c),
                redirectUri: 'http://localhost:7777/oauth/callback',
                scopes: SCOPES,
              },
            },
          },
        }),
      },
      { text: 'In Gemini CLI, sign in:', code: '/mcp auth mti' },
    ],
    notes: ['Google is moving Gemini CLI users to Antigravity, which signs in on its own (see below).'],
    docs: 'https://geminicli.com/docs/tools/mcp-server/',
  },
  {
    id: 'cursor-cli',
    name: 'Cursor CLI',
    group: 'terminal',
    signIn: 'client-id',
    steps: () => [
      {
        text: 'Use the same ~/.cursor/mcp.json as the Cursor editor (below), then sign in:',
        code: 'agent mcp login mti',
      },
    ],
    docs: 'https://cursor.com/docs/cli/mcp',
  },
  {
    id: 'opencode',
    name: 'OpenCode',
    group: 'terminal',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Add the server to opencode.json (or ~/.config/opencode/opencode.json):',
        code: json({ mcp: { mti: { type: 'remote', url: c.url } } }),
      },
      { text: 'Sign in:', code: 'opencode mcp auth mti' },
    ],
    docs: 'https://opencode.ai/docs/mcp-servers/',
  },
  {
    id: 'goose',
    name: 'Goose',
    group: 'terminal',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Run goose configure, add a Remote Extension (Streamable HTTP) with this address, or start a session with it:',
        code: `goose session --with-streamable-http-extension "${c.url}"`,
      },
      { text: 'Goose opens the sign-in in your browser on first use.' },
    ],
    docs: 'https://goose-docs.ai/docs/getting-started/using-extensions',
  },
  {
    id: 'amp',
    name: 'Amp',
    group: 'terminal',
    signIn: 'own',
    steps: (c) => [
      { text: 'Add the server; Amp opens the sign-in when it starts:', code: `amp mcp add mti ${c.url}` },
    ],
    docs: 'https://ampcode.com/docs/customize/mcp',
  },
  {
    id: 'kiro-cli',
    name: 'Kiro CLI',
    group: 'terminal',
    signIn: 'own',
    steps: (c) => [
      { text: 'Add the server:', code: `kiro-cli mcp add --name mti --url ${c.url} --scope global` },
      {
        text: 'Then set the scopes in ~/.kiro/settings/mcp.json, or Kiro asks for profile access instead of MTI’s:',
        code: json({ mcpServers: { mti: { url: c.url, oauthScopes: SCOPES } } }),
      },
    ],
    docs: 'https://kiro.dev/docs/mcp/configuration/',
  },
  {
    id: 'droid',
    name: 'Factory Droid',
    group: 'terminal',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Add the server, then sign in with /mcp inside Droid:',
        code: `droid mcp add mti ${c.url} --type http`,
      },
    ],
    docs: 'https://docs.factory.com/harness/mcp',
  },
  {
    id: 'kilo-cli',
    name: 'Kilo CLI',
    group: 'terminal',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Add the server to kilo.jsonc (or ~/.config/kilo/kilo.jsonc):',
        code: json({ mcp: { mti: { type: 'remote', url: c.url } } }),
      },
      { text: 'Sign in:', code: 'kilo mcp auth mti' },
    ],
    docs: 'https://kilo.ai/docs/features/mcp/using-mcp-in-kilo-code',
  },
  {
    id: 'devin-cli',
    name: 'Devin CLI and Devin Local',
    group: 'terminal',
    signIn: 'client-id',
    steps: (c) => [
      {
        text: 'Add the server with MTI’s client ID, then sign in:',
        code: `devin mcp add -s user mti ${c.url} --oauth-client-id ${cid(c)}\ndevin mcp login mti`,
      },
    ],
    docs: 'https://docs.devin.ai/cli/extensibility/mcp/configuration',
  },
  {
    id: 'cline-cli',
    name: 'Cline CLI',
    group: 'terminal',
    signIn: 'client-id',
    steps: () => [
      {
        text: 'Use the same settings as the Cline extension (below), then run cline mcp and choose Authorize OAuth.',
      },
    ],
    docs: 'https://docs.cline.bot/mcp/mcp-overview',
  },
  {
    id: 'warp',
    name: 'Warp',
    group: 'terminal',
    signIn: 'bridge',
    steps: (c) => [
      { text: 'In Settings → Agents → MCP servers, choose Add and paste:', code: bridgeEntry(c) },
      { text: 'The bridge opens the sign-in in your browser on first start.' },
    ],
    notes: ['Warp’s cloud agents cannot open a browser, so they cannot sign in.'],
    docs: 'https://docs.warp.dev/agents/capabilities/mcp',
  },

  // Editors and IDEs
  {
    id: 'cursor',
    name: 'Cursor',
    group: 'editor',
    signIn: 'client-id',
    steps: (c) => [
      {
        text: 'Add MTI to ~/.cursor/mcp.json (or .cursor/mcp.json in a project):',
        code: json({ mcpServers: { mti: { url: c.url, auth: { CLIENT_ID: cid(c), scopes: SCOPES } } } }),
      },
      { text: 'Open Cursor Settings → MCP and choose Login next to mti.' },
    ],
    docs: 'https://cursor.com/docs/context/mcp',
  },
  {
    id: 'vscode',
    name: 'VS Code with GitHub Copilot',
    group: 'editor',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Add the server from a terminal:',
        code: `code --add-mcp '${JSON.stringify({ name: 'mti', type: 'http', url: c.url })}'`,
      },
      {
        text: 'Or add it to .vscode/mcp.json:',
        code: json({ servers: { mti: { type: 'http', url: c.url } } }),
      },
      { text: 'Start the server from mcp.json or the MCP: List Servers command; VS Code opens the sign-in.' },
    ],
    notes: ['VS Code’s sign-in uses local port 33418; if another program holds it, sign-in fails.'],
    docs: 'https://code.visualstudio.com/docs/agents/reference/mcp-configuration',
  },
  {
    id: 'zed',
    name: 'Zed',
    group: 'editor',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Add to Zed’s settings.json (or Agent Panel → Add Server → Add Remote Server):',
        code: json({ context_servers: { mti: { url: c.url } } }),
      },
      { text: 'Choose Authenticate when Zed shows it.' },
    ],
    docs: 'https://zed.dev/docs/ai/mcp',
  },
  {
    id: 'kiro',
    name: 'Kiro',
    group: 'editor',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Add to ~/.kiro/settings/mcp.json:',
        code: json({ mcpServers: { mti: { url: c.url, oauthScopes: SCOPES } } }),
      },
      { text: 'Kiro opens the sign-in in your browser.' },
    ],
    docs: 'https://kiro.dev/docs/mcp/configuration/',
  },
  {
    id: 'kilo-code',
    name: 'Kilo Code',
    group: 'editor',
    signIn: 'own',
    steps: () => [
      { text: 'Use the same kilo.jsonc entry as Kilo CLI (above); the extension signs in through it.' },
    ],
    docs: 'https://kilo.ai/docs/features/mcp/using-mcp-in-kilo-code',
  },
  {
    id: 'cline',
    name: 'Cline',
    group: 'editor',
    signIn: 'client-id',
    steps: (c) => [
      { text: 'Add the server:', code: `cline mcp add mti ${c.url} --transport http --yes` },
      {
        text: 'Then, in Cline’s MCP settings file (cline_mcp_settings.json), make the entry use Streamable HTTP and MTI’s client ID:',
        code: json({
          mcpServers: { mti: { type: 'streamableHttp', url: c.url, oauthClient: { clientId: cid(c) } } },
        }),
      },
      { text: 'Choose Authorize OAuth next to mti.' },
    ],
    notes: [
      'The oauthClient setting comes from Cline’s source code; its documentation does not list it yet.',
    ],
    docs: 'https://docs.cline.bot/mcp/mcp-overview',
  },
  {
    id: 'windsurf',
    name: 'Windsurf (Devin Desktop)',
    group: 'editor',
    signIn: 'unknown',
    steps: (c) => [
      {
        text: 'Add to ~/.codeium/windsurf/mcp_config.json:',
        code: json({ mcpServers: { mti: { serverUrl: c.url } } }),
      },
      { text: 'If sign-in fails, replace the entry with the bridge:', code: bridgeEntry(c) },
    ],
    docs: 'https://docs.devin.ai/desktop/cascade/mcp',
  },
  {
    id: 'jetbrains',
    name: 'JetBrains IDEs (AI Assistant and Junie)',
    group: 'editor',
    signIn: 'bridge',
    steps: (c) => [
      {
        text: 'In Settings → Tools → AI Assistant → Model Context Protocol (MCP), choose Add and paste:',
        code: bridgeEntry(c),
      },
    ],
    notes: [
      'JetBrains does not document how AI Assistant signs in to remote servers, so the bridge is the safe route.',
    ],
    docs: 'https://www.jetbrains.com/help/ai-assistant/mcp.html',
  },
  {
    id: 'visual-studio',
    name: 'Visual Studio',
    group: 'editor',
    signIn: 'unknown',
    steps: (c) => [
      {
        text: 'Add to .mcp.json in your solution (or %USERPROFILE%\\.mcp.json):',
        code: json({ servers: { mti: { type: 'http', url: c.url } } }),
      },
      {
        text: 'Choose Authentication Required above the entry. If sign-in fails, use the bridge instead:',
        code: bridgeEntry(c, 'servers', { type: 'stdio' }),
      },
    ],
    docs: 'https://learn.microsoft.com/visualstudio/ide/mcp-servers',
  },
  {
    id: 'continue',
    name: 'Continue',
    group: 'editor',
    signIn: 'bridge',
    steps: (c) => [
      {
        text: 'Add .continue/mcpServers/mti.yaml:',
        code: [
          'name: MTI',
          'version: 0.0.1',
          'schema: v1',
          'mcpServers:',
          '  - name: mti',
          '    command: npx',
          '    args:',
          ...bridgeArgs(c).map((a) => `      - "${a}"`),
        ].join('\n'),
      },
    ],
    notes: ['Continue uses MCP tools only in agent mode.'],
    docs: 'https://docs.continue.dev/customize/deep-dives/mcp',
  },
  {
    id: 'roo',
    name: 'Roo Code',
    group: 'editor',
    signIn: 'bridge',
    steps: (c) => [{ text: 'Add to .roo/mcp.json:', code: bridgeEntry(c) }],
    notes: ['Roo Code’s repository was archived in May 2026.'],
    docs: 'https://docs.roocode.com/features/mcp/using-mcp-in-roo',
  },
  {
    id: 'augment',
    name: 'Augment Code',
    group: 'editor',
    signIn: 'unknown',
    steps: (c) => [
      {
        text: 'In Augment’s MCP settings choose Add remote MCP with this address, or from a terminal:',
        code: `auggie mcp add mti --transport http --url ${c.url}`,
      },
      { text: 'If sign-in fails, add the bridge as a local server instead:', code: bridgeEntry(c) },
    ],
    docs: 'https://docs.augmentcode.com/setup-augment/mcp',
  },

  // Chat apps and cloud agents
  {
    id: 'claude-apps',
    name: 'Claude (web, desktop and mobile)',
    group: 'app',
    signIn: 'own',
    steps: (c) => [
      {
        text: `In claude.ai, open Settings → Connectors, choose Add custom connector, enter ${c.url} and choose Add, then Connect.`,
      },
      {
        text: 'On Team and Enterprise plans an Owner adds it once in Claude’s admin settings, under Connectors; each member then chooses Connect.',
      },
    ],
    notes: ['A connector added on claude.ai also works in Claude Desktop and the mobile apps.'],
    docs: 'https://support.claude.com/en/articles/11175166',
  },
  {
    id: 'chatgpt',
    name: 'ChatGPT',
    group: 'app',
    signIn: 'own',
    steps: (c) => [
      {
        text: `In ChatGPT, open the custom MCP server setting (developer mode), enter ${c.url}, choose OAuth and create it.`,
      },
    ],
    notes: ['Which plans can add a custom MCP server changes over time; check OpenAI’s page for yours.'],
    docs: 'https://developers.openai.com/api/docs/guides/developer-mode',
  },
  {
    id: 'antigravity',
    name: 'Google Antigravity (IDE and CLI)',
    group: 'app',
    signIn: 'own',
    steps: (c) => [
      {
        text: 'Add to .agents/mcp_config.json (or your user MCP config):',
        code: json({ mcpServers: { mti: { serverUrl: c.url } } }),
      },
      { text: 'Choose Authenticate in Antigravity.' },
    ],
    docs: 'https://antigravity.google/docs/mcp',
  },
  {
    id: 'devin',
    name: 'Devin (cloud)',
    group: 'app',
    signIn: 'client-id',
    steps: (c) => [
      {
        text: `In Devin, open MCPs, add a new HTTP server with ${c.url}, choose OAuth and enter MTI’s client ID (${cid(c)}), then Connect.`,
      },
    ],
    docs: 'https://docs.devin.ai/work-with-devin/mcp',
  },
  {
    id: 'replit',
    name: 'Replit Agent',
    group: 'app',
    signIn: 'unknown',
    steps: (c) => [
      { text: `In Replit, open Integrations, add a personal MCP server with ${c.url}, then Test & save.` },
    ],
    docs: 'https://docs.replit.com/build/connect-via-mcp',
  },
  {
    id: 'lovable',
    name: 'Lovable and Bolt',
    group: 'app',
    signIn: 'unknown',
    steps: (c) => [{ text: `Add a custom MCP connector with ${c.url} and OAuth sign-in.` }],
    notes: ['These builders run in the cloud, so the bridge cannot help if their own sign-in fails.'],
    docs: 'https://docs.lovable.dev/integrations/custom-mcp',
  },
  {
    id: 'copilot-cloud',
    name: 'GitHub Copilot coding agent (cloud)',
    group: 'app',
    signIn: 'none',
    steps: () => [
      {
        text: 'GitHub’s cloud agent cannot use servers that need a sign-in. Use Copilot in VS Code or the Copilot CLI instead.',
      },
    ],
    docs: 'https://docs.github.com/en/copilot/how-tos/use-copilot-agents/cloud-agent/extend-cloud-agent-with-mcp',
  },
];

/** Where this site serves the bridge's sign-in file. */
export const BRIDGE_DOC_PATH = '/oauth/mcp-remote-client.json';

/**
 * The bridge's client ID metadata document. Its `client_id` is the URL it is served at, so the sign-in
 * service fetches it from this site; it allows only the bridge's fixed loopback port.
 */
export function bridgeClientMetadata(origin: string) {
  const site = new URL(origin).origin;
  return {
    client_id: `${site}${BRIDGE_DOC_PATH}`,
    client_name: 'MTI through mcp-remote',
    client_uri: `${site}/docs/mcp/agents`,
    redirect_uris: [
      `http://localhost:${BRIDGE_PORT}/oauth/callback`,
      `http://127.0.0.1:${BRIDGE_PORT}/oauth/callback`,
    ],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
    scope: 'mti:read mti:watch offline_access',
  };
}
