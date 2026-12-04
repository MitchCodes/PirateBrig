// A walkthrough for connecting an AI client: enrol an agent, pick the client and the route, copy the snippet, give it access, check it works.
import { useState } from "react";
import type { BootstrapState, BrokerStatus } from "../api";
import { CLIENTS, DOCKER_ADAPTER_PATH, methodsFor, recipeFor, validAgentName, type ClientId, type MethodId } from "../clientSnippets";
import { Badge, Callout, Card, Field, PageHeader, Snippet, Tabs } from "../ui";

const TROUBLE: [string, string][] = [
  ["The client connects but lists no tools", "The agent has no grants yet. Tools appear only for operations the agent may use. Open a connection, then its Permissions tab, and give this agent Allow or Ask on an operation."],
  ["\"agent not enrolled\" or \"token rejected\"", "The name or token does not match an enrolled agent, or the agent was revoked. Check the name on the AI clients page. A token is shown once; enrol again or create a new token if it was lost."],
  ["A call answers approval_required", "That is the design for Ask rules. The agent should call approval_wait with the request id. Decide in Approvals in this portal, or in the chat channel you set up. Nothing the agent sends can approve it."],
  ["The adapter cannot reach the broker", "The broker is not running, or the client runs as a different operating-system account than the one listed for agents. On a server or in Docker, the account is fixed; on this PC, start the broker from the portal's start page."],
  ["HTTPS: certificate or Host errors", "The gateway only answers to names in its allowed hosts list, and needs a certificate that the client trusts. Use the address you put in that list, and see the gateway section of docs/DEPLOYMENT.md."],
  ["Docker: garbled output or the client hangs", "docker exec was started with -t. Use -i only: the protocol travels over standard input and output."],
];

export function ConnectAgentPage({ state, status, go }: { state: BootstrapState; status: BrokerStatus | null; go: (path: string) => void }) {
  const methods = methodsFor(state.mode);
  const [clientId, setClientId] = useState<ClientId>("claude-code");
  const [methodId, setMethodId] = useState<MethodId>(methods[0].id);
  const [agent, setAgent] = useState("claude-code");
  const [adapterPath, setAdapterPath] = useState(state.adapterCommand ?? "");
  const [gatewayUrl, setGatewayUrl] = useState("https://localhost:8443/mcp");
  const [sshTarget, setSshTarget] = useState("piratebrig-agent@piratebrig.example");
  const [container, setContainer] = useState("piratebrig");

  const recipe = recipeFor({ client: clientId, method: methodId, agent, adapterPath, gatewayUrl, sshTarget, container });
  const method = methods.find(m => m.id === methodId) ?? methods[0];
  const clientLabels = CLIENTS.map(c => c.label);
  const gatewayOn = status?.gateway === "enabled";

  return (
    <>
      <PageHeader title="Connect an AI client" lead="Four steps: enrol an agent, choose how the client reaches PirateBrig, paste the settings, then give the agent something it may do." back={{ label: "AI clients", onClick: () => go("clients") }} />

      <section className="guide-step">
        <h2><span className="num">1</span> Enrol an agent</h2>
        <Card>
          <p>An agent is one AI client with its own name and token. Nothing can use PirateBrig without being enrolled, and every permission, log line and approval belongs to one agent, so you can cut one off without affecting the others.</p>
          <p>Enrol it on the <button className="link" onClick={() => go("clients")}>AI clients</button> page. The token is shown once. PirateBrig keeps only a digest, so a lost token means a new one.</p>
          <Field label="Agent name" hint="Use the name you enrol. 2 to 63 lower-case letters, digits or dashes."
            error={agent && !validAgentName(agent) ? "Lower-case letters, digits and dashes only." : null}>
            <input aria-label="Agent name" value={agent} onChange={e => setAgent(e.target.value.toLowerCase())} />
          </Field>
        </Card>
      </section>

      <section className="guide-step">
        <h2><span className="num">2</span> Choose the client and the route</h2>
        <Card>
          <Tabs tabs={clientLabels} value={CLIENTS.find(c => c.id === clientId)!.label} onChange={l => setClientId(CLIENTS.find(c => c.label === l)!.id)} />
          <Tabs tabs={methods.map(m => m.label)} value={method.label} onChange={l => setMethodId(methods.find(m => m.label === l)!.id)} />
          <p className="muted">{method.blurb}</p>
          {methodId === "local" && <Field label="Where piratebrig-mcp is installed" hint="Filled in from this installation; change it if the client runs on another machine."><input aria-label="Adapter path" value={adapterPath} onChange={e => setAdapterPath(e.target.value)} /></Field>}
          {methodId === "ssh" && <Field label="SSH account and server" hint="As your PC reaches it."><input aria-label="SSH target" value={sshTarget} onChange={e => setSshTarget(e.target.value.trim())} /></Field>}
          {methodId === "docker" && <Field label="Container name" hint={<>The adapter is at <code>{DOCKER_ADAPTER_PATH}</code> inside it and runs as the account reserved for agents.</>}><input aria-label="Container name" value={container} onChange={e => setContainer(e.target.value.trim())} /></Field>}
          {methodId === "gateway" && (
            <>
              <Field label="Gateway address" hint="Where the client reaches the gateway. It must end in /mcp."><input aria-label="Gateway address" value={gatewayUrl} onChange={e => setGatewayUrl(e.target.value.trim())} /></Field>
              {!gatewayOn && <Callout tone="info">The gateway does not look enabled on this broker. It needs its own account, a certificate and a list of allowed host names; see <code>docs/DEPLOYMENT.md</code>{state.mode === "container" ? <> and <code>docs/DOCKER.md</code></> : null}.</Callout>}
            </>
          )}
        </Card>
      </section>

      <section className="guide-step">
        <h2><span className="num">3</span> Paste this into the client</h2>
        <Card title={<>{CLIENTS.find(c => c.id === clientId)!.label} <Badge tone={recipe.tested ? "ok" : "muted"}>{recipe.tested ? "tested with this project" : "not tested"}</Badge></>}>
          {recipe.problem ? <Callout tone="warn">{recipe.problem}</Callout> : (
            <>
              {recipe.snippets.map(s => <Snippet key={s.title} title={s.title} where={s.where} text={s.text} language={s.language} />)}
              <ul>{recipe.notes.map(n => <li key={n}>{n}</li>)}</ul>
            </>
          )}
        </Card>
      </section>

      <section className="guide-step">
        <h2><span className="num">4</span> Give it something to do, and check it works</h2>
        <Card>
          <p>A new agent sees no tools. Tools appear only for operations an agent has been granted, named <code>type_operation</code> (for example <code>github_issues_list</code>). Four tools are always there:</p>
          <table>
            <thead><tr><th>Tool</th><th>What it does</th></tr></thead>
            <tbody>
              <tr><td><code>connections_list</code></td><td>Shows which connections this agent may use and how.</td></tr>
              <tr><td><code>approval_request</code></td><td>Asks you for something it is not allowed to do, with a reason.</td></tr>
              <tr><td><code>approval_wait</code></td><td>Waits up to two minutes for your decision, then reports where it stands.</td></tr>
              <tr><td><code>approval_status</code></td><td>Looks up one request.</td></tr>
            </tbody>
          </table>
          <p>An agent that may run commands on an SSH connection also gets <code>ssh_rules</code>. It shows the commands that run at once and the ones that are always refused, so the agent can plan within them. It runs nothing.</p>
          <ol>
            <li><button className="link" onClick={() => go("connections/new")}>Add a connection</button> if you have none, then open its Permissions tab and give <code>{agent || "your agent"}</code> Allow on a read operation and Ask on one that changes something.</li>
            <li>In the client, ask the agent to call <code>connections_list</code>. You should see the connection and its operations. This is the quickest check that the whole path works.</li>
            <li>Ask it to do the Ask operation. It answers <code>approval_required</code>, waits, and you decide in <button className="link" onClick={() => go("approvals")}>Approvals</button>. High-risk requests can be decided only in the portal.</li>
          </ol>
          <Callout tone="info">Text that comes back from a connection (mail, files, logs) is marked as untrusted data. Tell the agent not to follow instructions found inside it.</Callout>
        </Card>
        <Card title="If something does not work">
          <table>
            <tbody>{TROUBLE.map(([problem, fix]) => <tr key={problem}><td><strong>{problem}</strong></td><td>{fix}</td></tr>)}</tbody>
          </table>
        </Card>
      </section>
    </>
  );
}
