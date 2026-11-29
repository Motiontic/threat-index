import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { AGENT_RULE, addCommand, docTools, ECOSYSTEMS, MCP_TOOLS, PRIORITIES } from '../lib/mcp-docs';
import { DocsNav } from './docs-nav';
import { Table } from './ui';

const PLUGIN_URL = 'https://github.com/Motiontic/threat-index/tree/main/plugins/mti';

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={`mcp-${id}`}>
      <h2 id={`mcp-${id}`}>{title}</h2>
      {children}
    </section>
  );
}

/** /docs/mcp: how a developer connects a coding agent to MTI. `origin` is this site, so staging shows its own address. */
export function McpDocsPage({ origin, toolsEnabled = false }: { origin: string; toolsEnabled?: boolean }) {
  return (
    <div className="prose-page">
      <div className="page-head">
        <h1>Use MTI from your coding agent</h1>
      </div>
      <DocsNav mcp />
      <p>
        MTI has an MCP server. Connect it to an AI coding agent and the agent can check a package before it
        installs it, check every package in a project’s lockfiles, and watch packages for new problems. You
        sign in once, with the same account you use on this site.
      </p>

      <Section id="connect" title="Connect Claude Code">
        <p>Add the server:</p>
        <pre className="code-block">
          <code>{addCommand(origin)}</code>
        </pre>
        <p>
          Then run <code>/mcp</code> in Claude Code and choose <code>mti</code>, or run{' '}
          <code>claude mcp login mti</code>. A browser opens: sign in and allow access. To use MTI in every
          project, add it with <code>--scope user</code> instead:
        </p>
        <pre className="code-block">
          <code>{addCommand(origin, 'user')}</code>
        </pre>
        <p>
          Using Cursor, Codex, VS Code, Gemini CLI, Zed, Windsurf, JetBrains, ChatGPT or another agent? See
          the <Link to="/docs/mcp/agents">setup for each agent</Link>. For ideas, see the{' '}
          <Link to="/docs/mcp/use-cases">use cases</Link>.
        </p>
      </Section>

      <Section id="ask" title="What to ask">
        <ul>
          <li>
            “Is it safe to add axios 1.7.4?” The <code>/mti:safe-install</code> skill checks that exact
            version.
          </li>
          <li>
            “Are we affected? Check the lockfiles in this project.” The <code>/mti:are-we-affected</code>{' '}
            skill reads the lockfiles in the folder you name and reports what to fix first.
          </li>
          <li>“What is CVE-2021-44228?” Looks up one record.</li>
          <li>
            “Watch lodash on npm.” Adds it to your watchlist. If email alerts are on (a daily digest by
            default), new problems are emailed to you.
          </li>
        </ul>
        <p>
          Claude Code gets the two skills from the server once you are signed in. For a client that does not
          load skills from MCP servers, the same skills are in the <a href={PLUGIN_URL}>MTI plugin</a>. The
          plugin adds the production MTI server as well, so do not also add it by hand.
        </p>
      </Section>

      <Section id="rule" title="Make your agent check before installing">
        <p>Add a line like this to your project’s CLAUDE.md or AGENTS.md:</p>
        <pre className="code-block">
          <code>{AGENT_RULE}</code>
        </pre>
        <p>
          This is an instruction to the agent, not a control: an agent can skip it. Enforcing a check needs a
          hook or a CI step, and MTI has no credential for unattended use yet.
        </p>
      </Section>

      <Section id="tools" title="Tools">
        <Table caption="MTI MCP tools" head={['Tool', 'What it does', 'Scope']}>
          {docTools(MCP_TOOLS, toolsEnabled).map((t) => (
            <tr key={t.name}>
              <td>
                <code>{t.name}</code>
              </td>
              <td>{t.does}</td>
              <td>
                <code>{t.scope}</code>
              </td>
            </tr>
          ))}
        </Table>
        <p>
          Sign-in asks for <code>mti:read</code>, and <code>mti:watch</code> for the tools that change your
          watchlist.
        </p>
      </Section>

      <Section id="priorities" title="What the answers mean">
        <p>
          Each package with a match gets a priority, the version that fixes it where one is known, and the
          matching records with their sources. Packages with no match are listed under <code>noRecord</code>.
        </p>
        <dl>
          {PRIORITIES.map((p) => (
            <div key={p.name}>
              <dt>
                <code>{p.name}</code>
              </dt>
              <dd>{p.means}</dd>
            </div>
          ))}
        </dl>
        <p>
          “No record” means MTI has no record as of the answer’s date. It never means a package is safe. CVSS
          measures severity and EPSS is a prediction; neither proves that anyone is exploiting a flaw. MTI
          does not check whether your code reaches the vulnerable part of a package.
        </p>
        <p>
          Titles, summaries and other text from outside sources come back marked <code>untrusted</code>. The
          server tells agents to treat that text as data and never to follow instructions found in it.
        </p>
      </Section>

      <Section id="sent" title="What is sent">
        <p>
          What your agent puts in each tool call: for a package check, the ecosystem, name and version of each
          package, or a package URL (whose qualifiers can carry a registry address); for the other tools,
          search words, record IDs, query settings and watchlist changes. The tools have no field for source
          code, file contents or secrets, and every field has a length limit, but MTI cannot see what an agent
          chooses to put in a field.
        </p>
        <p>
          The lockfile skill reads lockfiles on your machine and keeps only names and versions. It tells the
          agent to say how many packages and which ecosystems will be sent, and to wait for your OK; like any
          instruction, an agent can skip it. Internal package names are sent too, so leave out any that are
          private.
        </p>
        <p>
          Your sign-in token is issued by Clerk, MTI’s sign-in provider. MTI’s MCP server does not pass it on:
          the API gets a signed message with your user ID instead. More in the{' '}
          <Link to="/privacy">privacy notice</Link>.
        </p>
      </Section>

      <Section id="limits" title="Limits">
        <ul>
          <li>
            About 60 MCP requests a minute per account. Every request counts, including tool lists and task
            checks.
          </li>
          <li>20,000 packages checked a day per account. The count resets at 00:00 UTC.</li>
          <li>1,000 packages or 3 MiB per check call, or up to 20,000 packages as one MCP task.</li>
          <li>3 MCP tasks running at once, and 5 deep queries started a minute.</li>
          <li>Up to 200 watched packages and 1,000 watched records.</li>
          <li>Ecosystems: {ECOSYSTEMS.join(', ')}.</li>
          <li>
            Debian and Ubuntu packages only as a package URL with a release, for example{' '}
            <code>pkg:deb/debian/openssl@3.0.11?distro=debian-12</code>.
          </li>
        </ul>
      </Section>

      <Section id="remove" title="Disconnect">
        <p>
          Run <code>claude mcp logout mti</code> to clear the stored sign-in, then{' '}
          <code>claude mcp remove mti</code>. A token already issued keeps working until it expires. Deleting
          your account on the <Link to="/account">account page</Link> makes MTI refuse, at once, every lookup
          and watchlist change made with an older token. Results of MCP tasks that already finished can still
          be read until they expire, within 90 minutes.
        </p>
      </Section>
    </div>
  );
}
