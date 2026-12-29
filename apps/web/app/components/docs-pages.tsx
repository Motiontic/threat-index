import { Fragment, type ReactNode } from 'react';
import { Link } from 'react-router';
import {
  AGENTS,
  type AgentDoc,
  type AgentGroup,
  BRIDGE_PORT,
  BRIDGE_VERSION,
  bridgeCommand,
  type DocsCtx,
  GROUP_TITLE,
  SIGN_IN_LABEL,
  SIGN_IN_MEANS,
  type SignIn,
} from '../lib/mcp-agents';
import { USE_CASE_GROUPS } from '../lib/mcp-use-cases';
import { DocsNav } from './docs-nav';
import { Table } from './ui';

const USE_CASE_COUNT = USE_CASE_GROUPS.reduce((n, g) => n + g.cases.length, 0);

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={`docs-${id}`}>
      <h2 id={`docs-${id}`}>{title}</h2>
      {children}
    </section>
  );
}

function Code({ children }: { children: string }) {
  return (
    <pre className="code-block">
      <code>{children}</code>
    </pre>
  );
}

// ─── /docs ──────────────────────────────────────────────────────────────────────────────────────────────

export function DocsHubPage({ mcp }: { mcp: boolean }) {
  return (
    <div className="prose-page">
      <div className="page-head">
        <h1>MTI docs</h1>
      </div>
      <DocsNav mcp={mcp} />
      <p>
        MTI (Motiontic Threat Index) keeps one record for each security issue its public sources report:
        vulnerabilities, exploits, malicious packages, breaches and AI incidents, with a credit for every
        source. You can use it on this website or from your coding agent.
      </p>
      <ul className="docs-cards">
        <li>
          <Link to="/docs/platform">Use the website</Link>
          <span>Search, read a record, browse by type, watch records and get email alerts.</span>
        </li>
        {mcp ? (
          <>
            <li>
              <Link to="/docs/mcp">Connect a coding agent</Link>
              <span>Add MTI’s MCP server, sign in, and see the tools, limits and what is sent.</span>
            </li>
            <li>
              <Link to="/docs/mcp/agents">Setup for each agent</Link>
              <span>
                Step-by-step setup for Claude Code, Cursor, Codex, VS Code, Gemini CLI, Zed, Windsurf,
                JetBrains, ChatGPT and more.
              </span>
            </li>
            <li>
              <Link to="/docs/mcp/use-cases">Use cases</Link>
              <span>{USE_CASE_COUNT} ways to use MTI from an agent, each with a prompt to try.</span>
            </li>
          </>
        ) : null}
      </ul>
    </div>
  );
}

// ─── /docs/platform ─────────────────────────────────────────────────────────────────────────────────────

export function PlatformDocsPage({ mcp, sourceCount }: { mcp: boolean; sourceCount: number }) {
  return (
    <div className="prose-page">
      <div className="page-head">
        <h1>Use the MTI website</h1>
      </div>
      <DocsNav mcp={mcp} />
      <p>
        MTI collects public security data from up to {sourceCount} sources, each on its own schedule (the
        busiest every 3 hours), and keeps one record for each issue they report. A record shows what the
        sources say: whether the issue is exploited in the wild, whether exploit code is public, how severe it
        is, which package versions it affects and which version fixes it, with a credit for every source.
      </p>

      <Section id="search" title="Search">
        <ul>
          <li>
            Type a CVE or advisory ID, a product, a package, a company or a word into the search box at the
            top of any page. Press <kbd>⌘K</kbd> (<kbd>Ctrl K</kbd> on Windows and Linux) to search from
            anywhere.
          </li>
          <li>
            On the <Link to="/search">search page</Link>, narrow the results by type (vulnerabilities,
            breaches, AI incidents, malicious packages, techniques, terms), by “exploited in the wild”, by
            severity and by year, and sort by best match or newest.
          </li>
          <li>
            Signed in, choose <strong>Save search</strong> to keep a search on your account page.
          </li>
        </ul>
      </Section>

      <Section id="record" title="Read a record">
        <p>
          A record page opens with a summary and <strong>At a glance</strong>: its severity score (CVSS),
          whether it is on CISA’s list of known exploited vulnerabilities (KEV), its exploit prediction (EPSS)
          and when it was published. Signed in, three tabs add more:
        </p>
        <ul>
          <li>
            <strong>Evidence:</strong> exploitation in the wild, public exploit code and detections, kept
            apart, each with its source and when it was first seen.
          </li>
          <li>
            <strong>Advisories:</strong> each source’s advisory, with the affected package versions and the
            fixed version where the source’s licence lets MTI show them; otherwise a link to the source.
          </li>
          <li>
            <strong>Changes:</strong> when it became exploited, got a public exploit, a fix or a new score.
          </li>
        </ul>
        <p>
          CVSS measures severity and EPSS is a prediction; neither proves that anyone is exploiting a flaw.
          The “exploited in the wild” flag means a source such as CISA’s KEV list reported real attacks. No
          flag does not mean no one is exploiting it.
        </p>
      </Section>

      <Section id="browse" title="Browse">
        <ul>
          <li>
            <Link to="/search?sig=kev">Exploited</Link> and{' '}
            <Link to="/search?type=vuln">Vulnerabilities</Link> list the newest first.
          </li>
          <li>
            <Link to="/breaches">Breaches</Link> lists company breaches;{' '}
            <Link to="/incidents?kind=ai">AI incidents</Link> and{' '}
            <Link to="/incidents?kind=cyber">cyber operations</Link> list incidents.
          </li>
          <li>
            Under <strong>More</strong>: the <Link to="/index">A–Z index</Link>,{' '}
            <Link to="/search?type=mal">malicious packages</Link>, attack{' '}
            <Link to="/techniques?framework=attack&framework=atlas&framework=capec">techniques</Link> (ATT&CK,
            ATLAS, CAPEC), weakness <Link to="/techniques?framework=cwe">terms</Link> (CWE),{' '}
            <Link to="/techniques?framework=airisk">AI risks</Link> (MIT AI Risk Repository),{' '}
            <Link to="/products">product names</Link> (NVD’s CPE dictionary), these docs and the{' '}
            <Link to="/sources">sources</Link>.
          </li>
        </ul>
      </Section>

      <Section id="account" title="Watch and get alerts">
        <ol>
          <li>
            <Link to="/sign-in">Sign in</Link>.
          </li>
          <li>
            On a record, choose <strong>Watch</strong>. From a coding agent you can also watch a package MTI
            tracks.
          </li>
          <li>
            On your <Link to="/account">account page</Link>, choose how alerts reach you: instant alerts when
            a watched record changes, and an email digest (daily, weekly or off). The digest is daily until
            you change it.
          </li>
        </ol>
        <p>
          The account page also lists your watchlist and saved searches, and lets you delete your account and
          its data.
        </p>
      </Section>

      <Section id="sources" title="Sources and licences">
        <p>
          Every record credits its sources. The <Link to="/sources">sources page</Link> lists each one, how it
          is fetched and its licence status; each source’s data keeps its own licence.
        </p>
      </Section>

      {mcp ? (
        <Section id="agents" title="From your coding agent">
          <p>
            The same data is available to AI coding agents through MTI’s MCP server: an agent can check
            packages before installing them and check a project’s lockfiles.{' '}
            <Link to="/docs/mcp">Connect an agent</Link>.
          </p>
        </Section>
      ) : null}
    </div>
  );
}

// ─── /docs/mcp/agents ───────────────────────────────────────────────────────────────────────────────────

const GROUP_ORDER: AgentGroup[] = ['terminal', 'editor', 'app'];
const SIGN_IN_ORDER: SignIn[] = ['own', 'client-id', 'bridge', 'unknown', 'none'];

function SignInBadge({ agent }: { agent: AgentDoc }) {
  return (
    <span className={`signin signin-${agent.signIn}`}>
      {SIGN_IN_LABEL[agent.signIn]}
      {agent.tested ? ' · tested' : ''}
    </span>
  );
}

function AgentSection({ agent, ctx }: { agent: AgentDoc; ctx: DocsCtx }) {
  return (
    <section aria-labelledby={`agent-${agent.id}`} className="agent">
      <h3 id={`agent-${agent.id}`}>{agent.name}</h3>
      <SignInBadge agent={agent} />
      {agent.steps(ctx).map((s) => (
        <Fragment key={s.text}>
          <p>{s.text}</p>
          {s.code ? <Code>{s.code}</Code> : null}
        </Fragment>
      ))}
      {agent.notes?.map((n) => (
        <p key={n} className="muted">
          {n}
        </p>
      ))}
      <p className="muted">
        <a href={agent.docs}>{agent.name.split(' (')[0]} documentation</a>
      </p>
    </section>
  );
}

export function AgentsDocsPage({ ctx }: { ctx: DocsCtx }) {
  return (
    <div className="prose-page">
      <div className="page-head">
        <h1>Connect MTI to your coding agent</h1>
      </div>
      <DocsNav mcp />
      <p>
        Every agent connects to the same address, <code>{ctx.url}</code>, and signs in with your MTI account
        in the browser. How the agent signs in decides the setup:
      </p>
      <dl>
        {SIGN_IN_ORDER.map((s) => (
          <div key={s}>
            <dt>
              <span className={`signin signin-${s}`}>{SIGN_IN_LABEL[s]}</span>
            </dt>
            <dd>{SIGN_IN_MEANS[s]}</dd>
          </div>
        ))}
      </dl>
      <p>
        “Tested” means MTI signed in to this server with that agent on 29 November 2026. The other setups
        follow each vendor’s documentation, which can lag behind its releases.
      </p>

      <Table caption="Agents and how they sign in" head={['Agent', 'Sign-in']}>
        {AGENTS.map((a) => (
          <tr key={a.id}>
            <td>
              <a href={`#agent-${a.id}`}>{a.name}</a>
            </td>
            <td>
              <SignInBadge agent={a} />
            </td>
          </tr>
        ))}
      </Table>

      <Section id="client-id" title="MTI’s client ID">
        {ctx.clientId ? (
          <>
            <p>Agents marked “Uses MTI’s client ID” need this value:</p>
            <Code>{ctx.clientId}</Code>
            <p>
              It is public: it only names MTI’s sign-in app for coding agents. You still sign in with your own
              account in the browser, and no secret is needed.
            </p>
          </>
        ) : (
          <p>This site has no client ID set, so agents that need one cannot connect here yet.</p>
        )}
      </Section>

      <Section id="bridge" title="The bridge (mcp-remote)">
        <p>
          For agents that cannot sign in to MTI themselves, mcp-remote runs on your machine, signs in for the
          agent and passes its requests on. It needs Node.js. Run it as the agent’s local command:
        </p>
        <Code>{bridgeCommand(ctx)}</Code>
        <ul>
          <li>
            mcp-remote is an open-source project that MTI does not maintain. Keep the version pinned (
            <code>{BRIDGE_VERSION}</code>), as above, so mcp-remote itself cannot change without you choosing
            it; npm still resolves its dependencies when it installs.
          </li>
          <li>
            It signs in with the sign-in file MTI publishes at <code>{ctx.bridgeDoc}</code>, which names port{' '}
            {BRIDGE_PORT} on your own machine as its return address. Keep that port free.
          </li>
          <li>It stores your sign-in tokens, unencrypted, in ~/.mcp-auth.</li>
        </ul>
      </Section>

      {GROUP_ORDER.map((g) => (
        <Section key={g} id={g} title={GROUP_TITLE[g]}>
          {AGENTS.filter((a) => a.group === g).map((a) => (
            <AgentSection key={a.id} agent={a} ctx={ctx} />
          ))}
        </Section>
      ))}
    </div>
  );
}

// ─── /docs/mcp/use-cases ────────────────────────────────────────────────────────────────────────────────

export function UseCasesPage() {
  return (
    <div className="prose-page">
      <div className="page-head">
        <h1>What you can do with MTI in a coding agent</h1>
      </div>
      <DocsNav mcp />
      <p>
        {USE_CASE_COUNT} ways to use MTI’s MCP server, each with a prompt to paste into your agent and the
        tools it uses. Not connected yet? <Link to="/docs/mcp/agents">Set up your agent</Link>.
      </p>
      <nav className="chips" aria-label="Use case groups">
        {USE_CASE_GROUPS.map((g) => (
          <a key={g.id} className="pill" href={`#docs-${g.id}`}>
            {g.title}
          </a>
        ))}
      </nav>
      {USE_CASE_GROUPS.map((g) => (
        <Section key={g.id} id={g.id} title={g.title}>
          {g.cases.map((c) => (
            <section key={c.id} aria-labelledby={`case-${c.id}`} className="use-case">
              <h3 id={`case-${c.id}`}>{c.title}</h3>
              <p>{c.why}</p>
              <Code>{c.ask}</Code>
              <p className="muted">
                Tools:{' '}
                {c.tools.map((t, i) => (
                  <Fragment key={t}>
                    {i > 0 ? ', ' : ''}
                    <code>{t}</code>
                  </Fragment>
                ))}
                {c.note ? `. ${c.note}` : ''}
              </p>
            </section>
          ))}
        </Section>
      ))}
    </div>
  );
}
