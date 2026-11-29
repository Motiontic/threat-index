import { NavLink } from 'react-router';

export const DOCS_LINKS = [
  { to: '/docs', label: 'Docs home', mcp: false },
  { to: '/docs/platform', label: 'Use the website', mcp: false },
  { to: '/docs/mcp', label: 'Connect an agent', mcp: true },
  { to: '/docs/mcp/agents', label: 'Setup for each agent', mcp: true },
  { to: '/docs/mcp/use-cases', label: 'Use cases', mcp: true },
] as const;

/** The row of links between the docs pages. The MCP pages are left out while MCP is switched off. */
export function DocsNav({ mcp }: { mcp: boolean }) {
  return (
    <nav className="chips docs-nav" aria-label="Docs">
      {DOCS_LINKS.filter((l) => mcp || !l.mcp).map((l) => (
        <NavLink key={l.to} to={l.to} end className="pill">
          {l.label}
        </NavLink>
      ))}
    </nav>
  );
}
