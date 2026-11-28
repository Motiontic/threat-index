import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { AGENT_RULE, addCommand, ECOSYSTEMS, MCP_TOOLS, PRIORITIES } from '../lib/mcp-docs';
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
export function McpDocsPage({ origin }: { origin: string }) {
  return (
    <div className="prose-page">
      <div className="page-head">
        <h1>Use MTI from your coding agent</h1>
      </div>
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
          <code>claude mcp login mti</code>. A browser opens: sign in and allow access. Add{' '}
          <code>--scope user</code> to the first command to use MTI in every project.
        </p>
        <p>
          Other MCP clients: MTI accepts clients that identify themselves with a client ID metadata document,
          as Claude Code does. It does not accept automatic client registration, so a client that needs it
          cannot connect yet.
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
          <li>“Watch lodash on npm.” Adds it to your watchlist; new problems are emailed to you.</li>
        </ul>
        <p>
          The two skills arrive over MCP in Claude Code 2.1.331 or later. For older clients, the same skills
          are in the <a href={PLUGIN_URL}>MTI plugin</a>.
        </p>
      </Section>

      <Section id="rule" title="Make your agent check before installing">
        <p>Add a line like this to your project’s CLAUDE.md or AGENTS.md:</p>
        <pre className="code-block">
          <code>{AGENT_RULE}</code>
        </pre>
        <p>
          This is an instruction to the agent, not a control: an agent can skip it. To enforce a check, run it
          in a hook or in CI.
        </p>
      </Section>

      <Section id="tools" title="Tools">
        <Table caption="MTI MCP tools" head={['Tool', 'What it does', 'Scope']}>
          {MCP_TOOLS.map((t) => (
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
          Each checked package gets a priority, the version that fixes it where one is known, and its sources.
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
          The ecosystem, name and version of each package you check, plus search words, record IDs and
          watchlist changes. Never source code, file contents or secrets. The lockfile skill reads lockfiles
          on your machine, keeps only names and versions, and tells the agent to show you what will be sent
          and wait for your OK. Internal package names are included, so leave out any that are private.
        </p>
        <p>
          Your sign-in token goes only to the MCP server. More in the{' '}
          <Link to="/privacy">privacy notice</Link>.
        </p>
      </Section>

      <Section id="limits" title="Limits">
        <ul>
          <li>60 tool calls a minute per account.</li>
          <li>20,000 packages checked a day per account.</li>
          <li>1,000 packages per check call, or 20,000 as one MCP task.</li>
          <li>Up to 200 watched packages and 1,000 watched records.</li>
          <li>Ecosystems: {ECOSYSTEMS.join(', ')}.</li>
        </ul>
      </Section>

      <Section id="remove" title="Disconnect">
        <p>
          Run <code>claude mcp remove mti</code>. Deleting your account on the{' '}
          <Link to="/account">account page</Link> also stops every sign-in token issued before, at once.
        </p>
      </Section>
    </div>
  );
}
