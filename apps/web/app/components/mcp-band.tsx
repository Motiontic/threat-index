import { Link } from 'react-router';
import { addCommand } from '../lib/mcp-docs';

/** The landing page's MCP block: what it is, the one command, and where the docs are. Shown only while MCP is on. */
export function McpBand({ origin }: { origin: string }) {
  return (
    <section className="panel mcp-band" aria-labelledby="mcp-band-title">
      <div className="ph">
        <h2 id="mcp-band-title">Use MTI from your coding agent</h2>
      </div>
      <p>
        MTI has an MCP server. Connect Claude Code, Cursor, Codex, VS Code or another coding agent, and it can
        check a package before installing it, check every package in a project’s lockfiles, and watch packages
        MTI tracks for new problems.
      </p>
      <pre className="code-block">
        <code>{addCommand(origin)}</code>
      </pre>
      <nav className="chips" aria-label="MCP docs">
        <Link className="pill" to="/docs/mcp">
          How to connect
        </Link>
        <Link className="pill" to="/docs/mcp/agents">
          Setup for each agent
        </Link>
        <Link className="pill" to="/docs/mcp/use-cases">
          Use cases
        </Link>
      </nav>
    </section>
  );
}
