// Credentials, access rules and AI clients.
import { useState } from "react";
import { del, post, loadInventory, roleOn, slug, when, ID_PATTERN, type BootstrapState, type BrokerStatus, type Connection, type Credential, type Principal, type Rule, type Token } from "../api";

/** How an operating-system account is shown: a Linux user id or a Windows security identifier. */
const accountName = (identity: string) => (identity.startsWith("uid:") ? `Linux account ${identity.slice(4)}` : `Windows account ${identity}`);
import { Badge, Callout, Card, Check, Confirm, Copyable, Dialog, Empty, Field, Icon, PageHeader, useAction, useLoad } from "../ui";
import { useEffect } from "react";

function useConnections() {
  const [items, setItems] = useState<Connection[]>([]);
  useEffect(() => { void loadInventory().then(r => { if (r.ok) setItems(r.data.resources); }); }, []);
  return items;
}

// ---------- credentials ----------

export function CredentialsPage() {
  const act = useAction();
  const list = useLoad<Credential[]>("/credentials", d => d.credentials ?? [], []);
  const connections = useConnections();
  const [form, setForm] = useState({ reference: "", kind: "ssh-private-key", username: "", secret: "" });
  const [revoking, setRevoking] = useState<string | null>(null);
  const usedBy = (ref: string) => connections.filter(c => c.credentialBindings?.some(b => b.credentialRef === ref)).map(c => c.id);
  const replacing = list.data.some(c => c.reference === form.reference && c.status === "active");

  async function submit() {
    const body = { ...form };
    // The secret leaves the page state as soon as it is sent, whether or not the broker accepts it.
    setForm(f => ({ ...f, secret: "" }));
    await act.run(replacing ? "Replace credential" : "Register credential", () => post("/credentials", body), list.reload);
  }

  return (
    <>
      <PageHeader title="Host credentials" lead="For managed Linux hosts in the separate host inventory. Keys and passwords the broker uses to log in to your hosts. They are encrypted by the broker and never shown again, here or to the AI." />
      {list.error && <Callout tone="danger">{list.error}</Callout>}
      {!list.loaded && <p role="status">Loading credentials…</p>}
      <Card title="Stored credentials">
        {list.loaded && list.data.length === 0 ? <Empty icon="key" title="No credentials stored"><p>Add one below, or while creating a connection.</p></Empty> : (
          <table>
            <thead><tr><th>Reference</th><th>Kind</th><th>Status</th><th>Used by</th><th>Version</th><th></th></tr></thead>
            <tbody>{list.data.map(c => (
              <tr key={c.reference}>
                <td><code>{c.reference}</code></td><td>{c.kind}</td>
                <td><Badge tone={c.status === "active" ? "ok" : "muted"}>{c.status}</Badge></td>
                <td>{usedBy(c.reference).join(", ") || <span className="muted">nothing</span>}</td><td>{c.generation}</td>
                <td>{c.status === "active" && <button className="btn ghost small" onClick={() => setRevoking(c.reference)}>Revoke</button>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
      {revoking && (
        <Confirm title={`Revoke ${revoking}?`} confirmLabel="Revoke" danger busy={act.busy} onCancel={() => setRevoking(null)}
          onConfirm={() => act.run("Revoke", () => post(`/credentials/${revoking}/revoke`), list.reload).then(() => setRevoking(null))}>
          <p>The broker stops using it at once. {usedBy(revoking).length > 0 ? `These connections will stop working until they get another credential: ${usedBy(revoking).join(", ")}.` : "No connection uses it."}</p>
        </Confirm>
      )}

      <Card title="Add or replace a credential">
        <div className="grid">
          <Field label="Reference" hint="A name connections refer to. Using an existing name replaces its secret."><input aria-label="Reference" value={form.reference} onChange={e => setForm({ ...form, reference: e.target.value })} /></Field>
          <Field label="Kind"><select aria-label="Kind" value={form.kind} onChange={e => setForm({ ...form, kind: e.target.value })}><option value="ssh-private-key">SSH private key</option><option value="password">Password</option><option value="token">Token</option></select></Field>
          <Field label="Username"><input aria-label="Username" value={form.username} onChange={e => setForm({ ...form, username: e.target.value })} /></Field>
        </div>
        <Field label="Secret" hint="Paste the key or password. It is cleared from this page when you submit.">
          <textarea aria-label="Secret" className="secret" autoComplete="off" spellCheck={false} rows={4} value={form.secret} onChange={e => setForm({ ...form, secret: e.target.value })} />
        </Field>
        {replacing && <Callout tone="warn">A credential named <code>{form.reference}</code> exists. Submitting replaces its secret for every connection that uses it.</Callout>}
        <div className="row"><button className="btn primary" disabled={act.busy || !form.reference || !form.secret} onClick={submit}>{replacing ? "Replace" : "Register"}</button></div>
      </Card>
    </>
  );
}

// ---------- access ----------

const EMPTY_RULE = { id: "", principalId: "", effect: "allow", action: "", resourceSelector: "", childSelector: "*" };

export function AccessPage({ go, status }: { go: (path: string) => void; status: BrokerStatus | null }) {
  const act = useAction();
  const principals = useLoad<Principal[]>("/principals", d => d.principals ?? [], []);
  const rules = useLoad<Rule[]>("/policy", d => d.rules ?? [], []);
  const connections = useConnections();
  const [identity, setIdentity] = useState("");
  const [account, setAccount] = useState("");
  const [rule, setRule] = useState(EMPTY_RULE);
  // An identity is bound to one of the accounts the broker accepts on its AI channel, and each account to one identity.
  const bound = new Set(principals.data.map(p => (p.bindingKind === "unix-uid" ? "uid:" + p.bindingValue : p.bindingValue)));
  const free = (status?.agentIdentities ?? []).filter(a => !bound.has(a));
  const chosen = account || free[0] || "";
  const [advanced, setAdvanced] = useState(false);
  const reload = async () => { await principals.reload(); await rules.reload(); };
  const kind = (p: Principal) => (p.bindingKind === "client-token" ? "remote client (token)" : p.bindingKind === "unix-uid" ? "Linux account" : "Windows account");

  return (
    <>
      <PageHeader title="Access" lead="Who the AI is, and what each AI identity may see or ask for. With no rule that allows something, the answer is no." />
      <Card title="AI identities">
        {principals.loaded && principals.data.length === 0 ? <Empty icon="users" title="No AI identities yet"><p>An identity stands for one AI client. Create one, then give it access to connections.</p></Empty> : (
          <table>
            <thead><tr><th>Identity</th><th>Kind</th><th>Status</th><th></th></tr></thead>
            <tbody>{principals.data.map(p => (
              <tr key={p.id}>
                <td><code>{p.id}</code></td><td>{kind(p)}</td><td><Badge tone={p.status === "active" ? "ok" : "muted"}>{p.status}</Badge></td>
                <td><button className="btn ghost small" disabled={act.busy} onClick={() => act.run("Update", () => post(`/principals/${p.id}/status`, { status: p.status === "active" ? "disabled" : "active" }), reload)}>{p.status === "active" ? "Disable (cuts access now)" : "Enable"}</button></td>
              </tr>
            ))}</tbody>
          </table>
        )}
        {free.length === 0 ? <p className="muted small">Every account the broker accepts on its AI channel already has an identity. Clients that connect over HTTPS get theirs when you create a token on the AI clients page.</p> : (
          <>
            <div className="row">
              <input aria-label="New identity" placeholder="new identity, e.g. agent" value={identity} onChange={e => setIdentity(slug(e.target.value))} />
              {free.length > 1 && <select aria-label="Account" value={chosen} onChange={e => setAccount(e.target.value)}>{free.map(a => <option key={a} value={a}>{accountName(a)}</option>)}</select>}
              <button className="btn secondary" disabled={act.busy || !ID_PATTERN.test(identity) || !chosen} onClick={() => act.run("Add identity", () => post("/principals", { id: identity, sid: chosen }), async () => { setIdentity(""); setAccount(""); await reload(); })}>Add identity</button>
            </div>
            <p className="muted small">The AI client is recognised by the account it connects as: {accountName(chosen)}. Clients that connect over HTTPS get an identity when you create a token on the AI clients page.</p>
          </>
        )}
      </Card>

      <Card title="Access by connection">
        {connections.length === 0 || principals.data.length === 0 ? <p className="muted">Needs at least one connection and one identity.</p> : (
          <table className="matrix">
            <thead><tr><th>Connection</th>{principals.data.map(p => <th key={p.id}>{p.id}</th>)}</tr></thead>
            <tbody>{connections.map(c => (
              <tr key={c.id}>
                <td><button className="link" onClick={() => go("hosts/" + c.id)}>{c.displayName}</button></td>
                {principals.data.map(p => { const r = roleOn(rules.data, p.id, c.id); return <td key={p.id}><Badge tone={r === "operator" ? "warn" : r === "observer" ? "ok" : "muted"}>{r === "none" ? "no access" : r}</Badge></td>; })}
              </tr>
            ))}</tbody>
          </table>
        )}
        <p className="muted small">Change access on a connection's own page, under Access.</p>
      </Card>

      <Card title="Individual rules" actions={<button className="btn ghost small" onClick={() => setAdvanced(!advanced)}>{advanced ? "Hide" : `Show ${rules.data.length}`}</button>}>
        {advanced && (
          <>
            <table>
              <thead><tr><th>Identity</th><th>Effect</th><th>Permission</th><th>Connection</th><th>Child</th><th></th></tr></thead>
              <tbody>{rules.data.map(r => (
                <tr key={r.id}><td>{r.principalId}</td><td><Badge tone={r.effect === "deny" ? "bad" : "ok"}>{r.effect}</Badge></td><td><code>{r.action}</code></td><td>{r.resourceSelector}</td><td>{r.childSelector}</td>
                  <td><button className="btn ghost small" onClick={() => act.run("Remove rule", () => del(`/policy/${r.id}`), reload)}>Remove</button></td></tr>
              ))}{rules.data.length === 0 && <tr><td colSpan={6} className="muted">No rules. Every request is refused.</td></tr>}</tbody>
            </table>
            <h3>Add a single rule</h3>
            <p className="muted small">For one permission on one connection, or a deny rule. A deny rule always wins over an allow rule.</p>
            <div className="grid">
              <Field label="Rule id"><input aria-label="Rule id" value={rule.id} onChange={e => setRule({ ...rule, id: e.target.value })} /></Field>
              <Field label="Identity"><select aria-label="Identity" value={rule.principalId} onChange={e => setRule({ ...rule, principalId: e.target.value })}><option value="">Choose…</option>{principals.data.map(p => <option key={p.id}>{p.id}</option>)}</select></Field>
              <Field label="Effect"><select aria-label="Effect" value={rule.effect} onChange={e => setRule({ ...rule, effect: e.target.value })}><option>allow</option><option>deny</option></select></Field>
              <Field label="Permission" hint="for example health.read"><input aria-label="Permission" value={rule.action} onChange={e => setRule({ ...rule, action: e.target.value })} /></Field>
              <Field label="Connection selector" hint="id:<connection> or tag:<tag>"><input aria-label="Connection selector" value={rule.resourceSelector} onChange={e => setRule({ ...rule, resourceSelector: e.target.value })} /></Field>
              <Field label="Child selector" hint="* for everything on it"><input aria-label="Child selector" value={rule.childSelector} onChange={e => setRule({ ...rule, childSelector: e.target.value })} /></Field>
            </div>
            <button className="btn secondary" disabled={act.busy || !rule.id || !rule.principalId || !rule.action || !rule.resourceSelector} onClick={() => act.run("Add rule", () => post("/policy/rules", rule), async () => { setRule(EMPTY_RULE); await reload(); })}>Add rule</button>
          </>
        )}
      </Card>
    </>
  );
}

// ---------- AI clients ----------

type EnrolledAgent = { name: string; id: string; token?: string | null; tokenFile?: string | null; command?: string };

export function ClientsPage({ state, status, go }: { state: BootstrapState; status: BrokerStatus | null; go?: (path: string) => void }) {
  const act = useAction();
  const tokens = useLoad<Token[]>("/tokens", d => d.tokens ?? [], []);
  const [form, setForm] = useState({ principalId: "", label: "", expires: true });
  const [issued, setIssued] = useState<{ token: string; principalId: string } | null>(null);
  const [revoking, setRevoking] = useState<Token | null>(null);
  const [enroll, setEnroll] = useState("");
  const [enrolled, setEnrolled] = useState<EnrolledAgent | null>(null);
  const [server, setServer] = useState("piratebrig.example");
  const gatewayOn = status?.gateway === "enabled";
  const tokenState = (t: Token): { tone: "ok" | "muted" | "warn"; label: string } =>
    t.revokedAt ? { tone: "muted", label: "revoked" } : t.expiresAt && new Date(t.expiresAt) < new Date() ? { tone: "warn", label: "expired" } : { tone: "ok", label: "active" };

  return (
    <>
      <PageHeader title="AI clients" lead="How Claude Code, Codex or another MCP client reaches this broker." actions={go && <button className="btn secondary" onClick={() => go("clients/connect")}>Connect an AI client</button>} />

      <Card title="Enroll an agent">
        <p>Nothing can use PirateBrig without being enrolled. Enrolling gives one AI client its own name and token, so you can grant it permissions, see what it did, and cut it off on its own.</p>
        <div className="row">
          <input aria-label="Agent name" placeholder="agent name, e.g. claude-code" value={enroll} onChange={e => setEnroll(slug(e.target.value))} />
          <button className="btn primary" disabled={act.busy || !ID_PATTERN.test(enroll)} onClick={() => act.run("Enroll agent", () => post<EnrolledAgent>("/agents", { name: enroll }), async r => { setEnrolled(r); setEnroll(""); await tokens.reload(); })}>Enroll</button>
        </div>
        <p className="muted small">After enrolling, give the agent permissions on a connection's Permissions tab.</p>
      </Card>

      {enrolled && (
        <Card title={`${enrolled.name} is enrolled`} actions={<button className="btn ghost small" onClick={() => setEnrolled(null)}>Close</button>}>
          {enrolled.tokenFile && !enrolled.command ? (
            <>
              <p>Its token was saved inside the container, where the adapter's account can read it. The client needs only the name, and starts the adapter with <code>docker exec</code>.</p>
              {go && <button className="btn primary" onClick={() => go("clients/connect")}>Show me the settings for my client</button>}
              <Callout tone="info">Anyone who can run <code>docker exec</code> as root, or read the container's volumes, can read the token and the broker's data. Docker access on this machine is full access.</Callout>
            </>
          ) : enrolled.tokenFile ? (
            <>
              <p>Its token was saved to a file only your account can read, beside the adapter. The client needs only its name:</p>
              <Copyable label="Claude Code command" value={`claude mcp add piratebrig -- ${enrolled.command}`} />
              <Copyable label="Codex command" value={`codex mcp add piratebrig -- ${enrolled.command}`} />
              <div className="row">{(state.clients ?? []).map(c => <button key={c} className="btn secondary" disabled={act.busy} onClick={() => act.run("Register with " + c, () => post("/bootstrap/client", { client: c, agent: enrolled.name }))}>Register with {c} for me</button>)}</div>
              <Callout tone="info">The token file stops unenrolled clients and tells agents apart. A program running as your own account could still read it. If that matters, run the broker on a server.</Callout>
            </>
          ) : (
            <>
              <Callout tone="warn">This is the only time the token is shown. Put it in the agent's token file on the server, or use it as a bearer token over HTTPS.</Callout>
              <Copyable label="Token" value={enrolled.token ?? ""} />
              <p>On the server, for an SSH agent named <code>{enrolled.name}</code>: save it as <code>/opt/piratebrig/mcp/agents/{enrolled.name}.token</code>, readable only by that agent's account, and set that account's forced command to <code>piratebrig-mcp --agent {enrolled.name}</code>.</p>
            </>
          )}
        </Card>
      )}

      {state.mode === "server" && (
        <Card title="Over SSH">
          <p>The client logs in to this server as a restricted account that can only run the adapter. Nothing new listens on the network, and no secret is stored in the client's configuration if your SSH key is in an agent.</p>
          <Field label="This server's name or address, as your PC reaches it"><input aria-label="Server name" value={server} onChange={e => setServer(e.target.value.trim())} /></Field>
          <Copyable label="Claude Code command" value={`claude mcp add piratebrig -- ssh piratebrig-agent@${server}`} />
          <Copyable label="Codex command" value={`codex mcp add piratebrig -- ssh piratebrig-agent@${server}`} />
          <p className="muted small">The install script creates the restricted account and fixes its command to <code>piratebrig-mcp --agent piratebrig-agent</code>. Enroll an agent named <code>piratebrig-agent</code> above, save its token as that account's token file, and grant it permissions. One account is one agent: create another account to tell a second agent apart.</p>
        </Card>
      )}

      <Card title="Over HTTPS with a token">
        {!gatewayOn && <Callout tone="info">The HTTPS gateway is not enabled on this broker. Tokens can be created now and will work once the gateway is installed and its account is listed in the broker's startup file, with a certificate and the list of host names it answers to.</Callout>}
        <p>For clients that cannot use SSH. A token is a secret the client keeps: anyone who copies it is that client until you revoke it. Prefer SSH where you can.</p>
        {tokens.data.length > 0 && (
          <table>
            <thead><tr><th>Client identity</th><th>Label</th><th>Status</th><th>Created</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
            <tbody>{tokens.data.map(t => { const s = tokenState(t); return (
              <tr key={t.id}><td><code>{t.principalId}</code></td><td>{t.label}</td><td><Badge tone={s.tone}>{s.label}</Badge></td><td>{when(t.createdAt)}</td><td>{when(t.expiresAt) || "never"}</td><td>{when(t.lastUsedAt) || "never"}</td>
                <td>{!t.revokedAt && <button className="btn ghost small" onClick={() => setRevoking(t)}>Revoke</button>}</td></tr>
            ); })}</tbody>
          </table>
        )}
        <h3>Create a token</h3>
        <div className="grid">
          <Field label="Client identity" hint="Created if it does not exist. Grant it access afterwards."><input aria-label="Client identity" value={form.principalId} onChange={e => setForm({ ...form, principalId: slug(e.target.value) })} placeholder="client-laptop" /></Field>
          <Field label="Label" hint="So you recognise it later."><input aria-label="Label" value={form.label} onChange={e => setForm({ ...form, label: e.target.value })} placeholder="Claude Code on my laptop" /></Field>
        </div>
        <Check checked={form.expires} onChange={v => setForm({ ...form, expires: v })}>Expire after 90 days</Check>
        <div className="row">
          <button className="btn primary" disabled={act.busy || !ID_PATTERN.test(form.principalId) || !form.label.trim()}
            onClick={() => act.run("Create token", () => post("/tokens", { principalId: form.principalId, label: form.label.trim(), expiresInDays: form.expires ? 90 : null }), async (d: any) => { setIssued({ token: d.token, principalId: d.principalId }); setForm({ principalId: "", label: "", expires: true }); await tokens.reload(); })}>Create token</button>
        </div>
      </Card>

      {issued && (
        <Dialog title="Copy this token now" onClose={() => setIssued(null)} wide>
          <Callout tone="warn">This is the only time it is shown. The broker keeps a digest, not the token, so it cannot be displayed again.</Callout>
          <Copyable label="Token" value={issued.token} />
          <h3>Claude Code</h3>
          <Copyable label="Claude Code command" value={`claude mcp add --transport http piratebrig https://${server}:8443/mcp --header "Authorization: Bearer ${issued.token}"`} />
          <h3>Other clients</h3>
          <p className="muted">Add an HTTP MCP server with the address <code>https://{server}:8443/mcp</code> and the header <code>Authorization: Bearer</code> followed by the token.</p>
          <p className="muted small">The identity <code>{issued.principalId}</code> has no access until you grant it some on a connection.</p>
          <div className="dialog-actions"><button className="btn primary" onClick={() => setIssued(null)}>I have copied it</button></div>
        </Dialog>
      )}
      {revoking && (
        <Confirm title={`Revoke the token “${revoking.label}”?`} confirmLabel="Revoke" danger busy={act.busy} onCancel={() => setRevoking(null)}
          onConfirm={() => act.run("Revoke token", () => post(`/tokens/${revoking.id}/revoke`), tokens.reload).then(() => setRevoking(null))}>
          <p>The client using it is refused from its next request on.</p>
        </Confirm>
      )}
      <p className="muted small"><Icon name="shield" size={14} /> Whichever way a client connects, the broker checks every request against that identity's access rules.</p>
    </>
  );
}
