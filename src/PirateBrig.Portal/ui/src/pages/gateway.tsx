import { TestResults } from "../testResults";
// Connections of every type: the list, the guided setup, and the page for one connection with its permissions.
import { useCallback, useEffect, useRef, useState } from "react";
import {
  browser, del, describe, get, post, slug, remaining, when, oauthRedirectUri, ID_PATTERN, FINGERPRINT, EMPTY_SSH, needsHostKeyConfirmation, sshConfig, sshFormFrom, demoConfig, demoFormFrom, TEMPORARY_CHOICES,
  type ConnectorInfo, type GatewayConnection, type GatewayTest, type GrantRow, type AuditEvent, type Principal, type RuleCheckResult, type SshForm, type DemoForm, type OAuthReturn,
} from "../api";
import { FORMS, configFromValues, defaultValues, missing, secretFromValues, valuesFromConfig } from "../forms";
import { SpecFields, type FormState } from "./connectorForm";
import { HostSetup, RuleLines, SshFields } from "./sshHost";
import { accessProblems } from "../sshAccess";
import { Badge, Callout, Card, Check, Confirm, Empty, Field, Icon, PageHeader, Spinner, confirmNavigation, useUnsavedChanges, Stepper, Tabs, useAction, useLoad, useToast, type Tone } from "../ui";

type Go = (path: string) => void;

const connectorCategory = (type: string) => ["ssh", "docker", "kubernetes"].includes(type) ? "Infrastructure" : ["directory", "sqlite", "postgresql", "mysql", "sqlserver", "mongodb", "pinecone", "drive", "git"].includes(type) ? "Data & files" : ["gmail", "smtp", "slack", "discord"].includes(type) ? "Communication" : "Other";
const TYPE_ICON: Record<string, string> = { ssh: "server", demo: "flask", directory: "box", docker: "box", kubernetes: "box", gmail: "bot", slack: "bot", discord: "bot" };
const stateTone = (c: GatewayConnection): Tone => (c.enabled ? "ok" : "muted");

function useConnectors() {
  return useLoad<ConnectorInfo[]>("/connectors", d => d.connectors ?? [], []);
}

// ---------- the editors of each type ----------

function DemoFields({ f, set }: { f: DemoForm; set: (v: DemoForm) => void }) {
  return (
    <div className="grid">
      <RuleLines label="Allowed keys" hint="Exact key names, not patterns. These run at once." placeholder="one key per line, e.g. notes.today" value={f.allowedKeys} onChange={v => set({ ...f, allowedKeys: v })} />
      <RuleLines label="Blocked keys" hint="Exact key names. Always refused." placeholder="one key per line, e.g. secrets.token" value={f.blockedKeys} onChange={v => set({ ...f, blockedKeys: v })} />
    </div>
  );
}

/** A connection type with no form of its own yet is edited as its configuration document. */
function JsonFields({ value, onChange, secret, setSecret, needsSecret }: { value: string; onChange: (v: string) => void; secret: string; setSecret: (v: string) => void; needsSecret: boolean }) {
  return (
    <>
      <Field label="Configuration" hint="JSON. The broker checks it and reports any problem field by field."><textarea aria-label="Configuration" className="rules" rows={10} spellCheck={false} value={value} onChange={e => onChange(e.target.value)} /></Field>
      {needsSecret && <Field label="Secret" hint="Encrypted by the broker and never shown again."><textarea aria-label="Secret" className="secret" autoComplete="off" spellCheck={false} rows={4} value={secret} onChange={e => setSecret(e.target.value)} /></Field>}
    </>
  );
}

type Draft = { ssh: SshForm; demo: DemoForm; json: string; secret: string; form: FormState };
const EMPTY_FORM: FormState = { values: {}, extra: {}, secrets: {} };
const EMPTY_DRAFT: Draft = { ssh: EMPTY_SSH, demo: { allowedKeys: "", blockedKeys: "" }, json: "{}", secret: "", form: EMPTY_FORM };

/** A new draft for a type: a form-driven type starts from its defaults. */
function freshDraft(type: string): Draft {
  const spec = FORMS[type];
  return spec ? { ...EMPTY_DRAFT, form: { values: defaultValues(spec), extra: {}, secrets: {} } } : EMPTY_DRAFT;
}

/** A draft for a stored configuration, so a form shows what is saved and keeps keys it has no field for. */
function draftFromConfig(type: string, config: any): Draft {
  const spec = FORMS[type];
  const form = spec ? { ...valuesFromConfig(spec, config), secrets: {} } : EMPTY_FORM;
  return { ...EMPTY_DRAFT, ssh: sshFormFrom(config), demo: demoFormFrom(config), json: JSON.stringify(config, null, 2), form };
}

function configOf(type: string, d: Draft): unknown {
  if (type === "ssh") return sshConfig(d.ssh);
  if (type === "demo") return demoConfig(d.demo);
  const spec = FORMS[type];
  if (spec) return configFromValues(spec, d.form.values, d.form.extra);
  return JSON.parse(d.json || "{}");
}

/** The secret to send: undefined keeps the stored one (on an edit) or sends none. */
function secretOf(type: string, d: Draft): string | undefined {
  const spec = FORMS[type];
  return spec ? secretFromValues(spec, d.form.secrets) : d.secret || undefined;
}

/** Secrets leave the page state as soon as they are sent, whether or not the broker accepts them. */
const withoutSecrets = (d: Draft): Draft => ({ ...d, secret: "", form: { ...d.form, secrets: {} } });

/** Why this draft cannot be sent yet, or null. */
function blocker(info: ConnectorInfo, d: Draft, editing: boolean): string | null {
  if (info.type === "ssh") {
    if (!d.ssh.address.trim() || !d.ssh.username.trim()) return "Enter the host address and user";
    if (!Number.isInteger(Number(d.ssh.port)) || Number(d.ssh.port) < 1 || Number(d.ssh.port) > 65535) return "Enter an SSH port from 1 to 65535";
    if (!FINGERPRINT.test(d.ssh.fingerprint.trim())) return "Enter a valid SHA256 host key fingerprint";
    if (needsHostKeyConfirmation(d.ssh)) return "Confirm the host key first";
    if (!editing && !(d.ssh.authentication === "key" && d.ssh.keySource === "generate") && !d.secret.trim()) return "Enter the private key or password";
    return accessProblems(d.ssh.access, { mode: d.ssh.mode, authentication: d.ssh.authentication })[0] ?? null;
  }
  const spec = FORMS[info.type];
  return spec ? missing(spec, d.form.values, d.form.secrets, editing) : null;
}

function Fields({ info, d, set, editing }: { info: ConnectorInfo; d: Draft; set: (d: Draft) => void; editing: boolean }) {
  if (info.type === "ssh") return <SshFields f={d.ssh} set={v => set({ ...d, ssh: v })} secret={d.secret} setSecret={v => set({ ...d, secret: v })} editing={editing} />;
  if (info.type === "demo") return <DemoFields f={d.demo} set={v => set({ ...d, demo: v })} />;
  const spec = FORMS[info.type];
  if (spec) return <SpecFields spec={spec} state={d.form} set={form => set({ ...d, form })} editing={editing} />;
  return <JsonFields value={d.json} onChange={v => set({ ...d, json: v })} secret={d.secret} setSecret={v => set({ ...d, secret: v })} needsSecret={info.requiresSecret || !!info.acceptsSecret} />;
}

// ---------- list ----------

export function GatewayConnectionsPage({ go }: { go: Go }) {
  const list = useLoad<GatewayConnection[]>("/gateway/connections", d => d.connections ?? [], []);
  const connectors = useConnectors();
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [enabled, setEnabled] = useState("");
  const visible = list.data.filter(c => `${c.name} ${c.id} ${c.type}`.toLowerCase().includes(query.toLowerCase()) && (!kind || c.type === kind) && (!enabled || c.enabled === (enabled === "on")));
  const title = (t: string) => connectors.data.find(c => c.type === t)?.title ?? t;
  return (
    <>
      <PageHeader title="Connections" lead="Systems your AI agents can use through PirateBrig: servers, mail, files, databases and more. An agent can use nothing until you create a connection and grant it access."
        actions={<><button className="btn secondary" onClick={() => go("hosts")}>Linux hosts</button><button className="btn primary" onClick={() => go("connections/new")}><Icon name="plus" size={16} /> New connection</button></>} />
      {list.error && <Callout tone="danger">{list.error}</Callout>}
      {list.loaded && list.data.length === 0 && (
        <Empty icon="plug" title="No connections yet">
          <p>Add one, then grant an agent access to it. Nothing is switched on until you do.</p>
          <button className="btn primary" onClick={() => go("connections/new")}><Icon name="plus" size={16} /> New connection</button>
        </Empty>
      )}
      <div className="connection-filters">
        <Field label="Find a connection"><input type="search" aria-label="Find a connection" placeholder="Search name, id or type" value={query} onChange={e => setQuery(e.target.value)} /></Field>
        <Field label="Type"><select aria-label="Type" value={kind} onChange={e => setKind(e.target.value)}><option value="">All types</option>{[...new Set(list.data.map(c => c.type))].sort().map(t => <option key={t} value={t}>{title(t)}</option>)}</select></Field>
        <Field label="State"><select aria-label="State" value={enabled} onChange={e => setEnabled(e.target.value)}><option value="">All states</option><option value="on">On</option><option value="off">Off</option></select></Field>
      </div>
      {!list.loaded && !list.error && <p role="status">Loading connections…</p>}
      {list.loaded && list.data.length > 0 && visible.length === 0 && <Empty title="No matching connections"><p>Try another name or clear the filters.</p><button className="btn secondary" onClick={() => { setQuery(""); setKind(""); setEnabled(""); }}>Clear filters</button></Empty>}
      <p className="muted small">{list.loaded ? `${visible.length} connections shown. Open a connection to test it; enabled state is not a health check.` : ""}</p>
      <div className="cards connection-list">
        {visible.map(c => (
          <article key={c.id} className="conn">
            <header>
              <span className="conn-icon"><Icon name={TYPE_ICON[c.type] ?? "plug"} size={22} /></span>
              <div><h2><a href={"#/connections/" + c.id}>{c.name}</a></h2><code>{c.id}</code></div>
              <Badge tone={stateTone(c)}>{c.enabled ? "On" : "Off"}</Badge>
            </header>
            <dl>
              <div><dt>Type</dt><dd>{title(c.type)}</dd></div>
              <div><dt>Secret</dt><dd>{c.hasSecret ? "stored, encrypted" : "none"}</dd></div>
              <div><dt>Access</dt><dd>{c.grants === 0 ? "no agent" : c.grants === 1 ? "1 active grant" : `${c.grants} active grants`}</dd></div>
            </dl>
            <footer onClick={e => e.stopPropagation()}><span className="muted small">Changed {when(c.updatedAt)}</span><button className="btn ghost small" onClick={() => go("connections/" + c.id)}>Open <Icon name="chevron" size={14} /></button></footer>
          </article>
        ))}
      </div>
    </>
  );
}

// ---------- new ----------

export function NewGatewayConnectionPage({ go }: { go: Go }) {
  const act = useAction();
  const toast = useToast();
  const connectors = useConnectors();
  const existing = useLoad<GatewayConnection[]>("/gateway/connections", d => d.connections ?? [], []);
  const [info, setInfo] = useState<ConnectorInfo | null>(null);
  const [name, setName] = useState("");
  const [id, setId] = useState("");
  const [touched, setTouched] = useState(false);
  const [d, setD] = useState<Draft>(EMPTY_DRAFT);
  const [stage, setStage] = useState(0);
  const [showAll, setShowAll] = useState(false);
  const [category, setCategory] = useState("All");
  const clearDirty = useUnsavedChanges(!!info && (!!name || !!id || d !== EMPTY_DRAFT));

  const idError = !id ? null : !ID_PATTERN.test(id) ? "Lower-case letters, digits and dashes; 2 to 63 characters." : existing.data.some(c => c.id === id) ? "A connection with this id already exists." : null;

  async function create() {
    if (!info) return;
    let config: unknown;
    try { config = configOf(info.type, d); } catch { toast(false, "The configuration is not valid JSON."); return; }
    const secret = secretOf(info.type, d);
    setD(withoutSecrets);
    const generateKey = info.type === "ssh" && d.ssh.authentication === "key" && d.ssh.keySource === "generate";
    const r = await act.run("Create connection", () => post("/gateway/connections", { id, type: info.type, name: name.trim() || id, config, ...(generateKey ? { generateKey: true } : { secret }) }));
    // A host that is reached through the helper or the login shell has to be set up before it works: go to the steps, not to the overview.
    const needsHost = info.type === "ssh" && (d.ssh.mode === "strict" || d.ssh.access.viaShell.length > 0);
    if (r.ok) { clearDirty(); go("connections/" + id + (needsHost ? "/host-setup" : "")); }
  }

  if (!info) {
    return (
      <>
        <PageHeader title="New connection" back={{ label: "Connections", onClick: () => go("connections") }} lead="Choose what to connect." />
        {connectors.error && <Callout tone="danger">{connectors.error}</Callout>}
        {!connectors.loaded && !connectors.error && <p role="status">Loading connection types…</p>}
        <Tabs tabs={["All", "Infrastructure", "Data & files", "Communication", "Other"]} value={category} onChange={setCategory} />
        <div className="cards types">
          {connectors.data.filter(c => category === "All" || connectorCategory(c.type) === category).map(c => (
            <button key={c.type} className="type" onClick={() => { setInfo(c); setD(freshDraft(c.type)); setStage(0); }}>
              <Icon name={TYPE_ICON[c.type] ?? "plug"} size={28} /><h3>{c.title}</h3><p>{c.description}</p>
            </button>
          ))}
          {(category === "All" || category === "Infrastructure") && <button className="type" onClick={() => go("hosts/new")}><Icon name="server" size={28} /><h3>Linux host (managed)</h3><p>Health, metrics, services, containers and planned restarts through the reviewed helper. Uses the separate host inventory and host access rules.</p></button>}
        </div>
      </>
    );
  }

  const hostIssue = !id || idError ? (idError || "Enter a connection name and id") : !d.ssh.address.trim() || !d.ssh.username.trim() ? "Enter the host address and user" : !Number.isInteger(Number(d.ssh.port)) || Number(d.ssh.port) < 1 || Number(d.ssh.port) > 65535 ? "Enter an SSH port from 1 to 65535" : !FINGERPRINT.test(d.ssh.fingerprint.trim()) ? "Enter a valid SHA256 host key fingerprint" : needsHostKeyConfirmation(d.ssh) ? "Confirm the host key first" : null;
  const authenticationIssue = !(d.ssh.authentication === "key" && d.ssh.keySource === "generate") && !d.secret.trim() ? "Enter the private key or password" : null;
  const stageIssue = stage === 0 ? hostIssue : stage === 1 ? authenticationIssue : blocker(info, d, false);
  return (
    <>
      <PageHeader title={`New ${info.title} connection`} back={{ label: "Choose another type", onClick: () => { if (confirmNavigation()) { setInfo(null); setD(EMPTY_DRAFT); } } }} />
      {info.type === "ssh" && <Check checked={showAll} onChange={setShowAll}>Show all settings</Check>}
      {info.type === "ssh" && !showAll && <Stepper steps={["Host", "Authentication", "Access", "Review & save"]} current={stage} />}
      <Card title={info.type === "ssh" && !showAll ? ["Host details", "Authentication", "Access method & capabilities", "Review connection"][stage] : "Details"}>
        <div className="grid" hidden={info.type === "ssh" && !showAll && stage !== 0}>
          <Field label="Name"><input aria-label="Name" value={name} onChange={e => { setName(e.target.value); if (!touched) setId(slug(e.target.value)); }} placeholder="e.g. Media server" autoFocus /></Field>
          <Field label="Id" hint="How the audit log and permissions refer to it. It cannot be changed later." error={idError}><input aria-label="Id" value={id} onChange={e => { setTouched(true); setId(e.target.value); }} /></Field>
        </div>
        {info.type === "ssh" ? <SshFields f={d.ssh} set={ssh => setD({ ...d, ssh })} secret={d.secret} setSecret={secret => setD({ ...d, secret })} editing={false} stage={showAll ? undefined : stage} /> : <Fields info={info} d={d} set={setD} editing={false} />}
        {info.type === "ssh" && stage === 3 && <dl className="facts">
          <div><dt>Connection</dt><dd>{name || id} <code>{id}</code></dd></div>
          <div><dt>Host</dt><dd>{d.ssh.username}@{d.ssh.address}:{d.ssh.port}</dd></div>
          <div><dt>Authentication</dt><dd>{d.ssh.authentication === "password" ? "Password" : d.ssh.keySource === "generate" ? "Broker-generated SSH key" : "Provided SSH key"}</dd></div>
          <div><dt>Access method</dt><dd>{d.ssh.mode === "strict" ? "Reviewed helper" : "Login shell"}</dd></div>
          <div><dt>Host key</dt><dd><code>{d.ssh.fingerprint || "Not provided"}</code></dd></div>
          <div><dt>After saving</dt><dd>Follow Host setup if needed, test the connection, then switch it on explicitly. Grant agent permissions separately.</dd></div>
        </dl>}
        {info.type === "ssh" && !showAll && <div className="wizard-controls"><button className="btn secondary" disabled={stage === 0 || act.busy} onClick={() => setStage(stage - 1)}>Back</button>{stage < 3 && <button className="btn primary" disabled={!!stageIssue} onClick={() => setStage(stage + 1)}>Continue</button>}</div>}
        <Callout tone="info">The connection is created switched off, and no agent can use it until you grant access on its page.</Callout>
        {(() => {
          const why = blocker(info, d, false);
          return (
            <div className="row">
              <button className="btn primary" hidden={info.type === "ssh" && !showAll && stage !== 3} disabled={act.busy || !id || !!idError || !!why} onClick={create}>{act.busy ? "Creating…" : "Create connection"}</button>
              {(info.type === "ssh" && !showAll && stage < 3 ? stageIssue : why) && <span className="muted small" role="status">{info.type === "ssh" && !showAll && stage < 3 ? stageIssue : why}</span>}
            </div>
          );
        })()}
        {info.oauth && <p className="muted small">You sign in with Google on the connection's page after it is created.</p>}
      </Card>
    </>
  );
}

// ---------- one connection ----------

const TABS = ["Overview", "Permissions", "Settings", "Activity", "Rule tester"] as const;
const SSH_TABS = ["Overview", "Permissions", "Settings", "Host setup", "Activity", "Rule tester"] as const;
type TabName = (typeof SSH_TABS)[number];

export function GatewayConnectionPage({ id, go, startTab }: { id: string; go: Go; startTab?: TabName }) {
  const act = useAction();
  const toast = useToast();
  const connectors = useConnectors();
  const [tab, setTab] = useState<TabName>(startTab ?? "Overview");
  const [data, setData] = useState<{ connection: GatewayConnection; config: any } | null>(null);
  const [missing, setMissing] = useState(false);
  const [result, setResult] = useState<GatewayTest | null>(null);
  const [removing, setRemoving] = useState(false);

  const load = useCallback(async () => {
    const r = await get(`/gateway/connections/${id}`);
    if (r.ok) setData(r.data); else setMissing(true);
  }, [id]);
  useEffect(() => { void load(); }, [load]);

  if (missing) return <><PageHeader title="Unable to load connection" back={{ label: "Connections", onClick: () => go("connections") }} /><Empty title="The connection is unavailable"><p>It may have been removed, or the broker could not be reached.</p><button className="btn secondary" onClick={() => { setMissing(false); void load(); }}>Try again</button></Empty></>;
  if (!data) return <p>Loading…</p>;
  const c = data.connection;
  const info = connectors.data.find(x => x.type === c.type);
  const test = () => act.run("Test", () => post<GatewayTest>(`/gateway/connections/${id}/test`), result => { setResult(result); toast(result.ok, result.ok ? "Connection test passed" : "Connection test failed"); }, false);
  const toggle = () => act.run(c.enabled ? "Switch off" : "Switch on", () => post(`/gateway/connections/${id}/enabled`, { enabled: !c.enabled }), load);

  return (
    <>
      <PageHeader title={c.name} back={{ label: "Connections", onClick: () => go("connections") }}
        lead={<><code>{c.id}</code> · {info?.title ?? c.type} <Badge tone={stateTone(c)}>{c.enabled ? "On" : "Off"}</Badge></>}
        actions={<><button className="btn secondary" disabled={act.busy} onClick={test}><Icon name="refresh" size={16} /> Test</button><button className={"btn " + (c.enabled ? "secondary" : "primary")} disabled={act.busy} onClick={toggle}>{c.enabled ? "Switch off" : "Switch on"}</button></>} />
      <Tabs tabs={c.type === "ssh" ? SSH_TABS : TABS} value={tab} onChange={next => { if (!confirmNavigation()) return false; setTab(next); return true; }} />

      {tab === "Overview" && (
        <>
          <Card title="Last test">
            {!result ? <p className="muted">Not tested in this session. A test connects, checks the host's identity where there is one, and tries the stored secret. It changes nothing.</p> : (
              <TestResults result={result} ssh={c.type === "ssh"} />
            )}
          </Card>
          {c.type === "ssh" && (data.config?.mode === "strict" ? (!result || result.helperReviewed !== "matches") : (data.config?.viaShell?.length ?? 0) > 0 && (!result || result.typedOperations !== "ready")) && (
            <Callout tone="info" title="Set up the host">{data.config?.mode === "strict" ? "The host needs the reviewed helper, an account for it and the public key." : "The host needs an account for PirateBrig and, for what you allowed, a few sudo lines."} Your own AI agent can do that from the steps on the Host setup tab. <div className="row"><button className="btn secondary" onClick={() => setTab("Host setup")}>Open Host setup</button></div></Callout>
          )}
          {info?.oauth && <GoogleSignIn connection={c} info={info} />}
          <Card title="Facts">
            <dl className="facts">
              <div><dt>State</dt><dd>{c.enabled ? "On: agents with a grant can use it" : "Off: nothing can use it"}</dd></div>
              <div><dt>Secret</dt><dd>{c.hasSecret ? "stored, encrypted by the broker" : "none"}</dd></div>
              <div><dt>Version</dt><dd>{c.revision} (a change cancels approvals that were waiting for an earlier version)</dd></div>
              <div><dt>Operations</dt><dd>{info?.operations.map(o => `${o.title} (${o.risk})`).join(", ")}</dd></div>
            </dl>
          </Card>
          <Card title="Remove this connection" tone="danger">
            <p>Removes it with its grants and any approval waiting for it. The audit history is kept. It has to be switched off first.</p>
            <button className="btn danger" disabled={c.enabled || act.busy} onClick={() => setRemoving(true)}><Icon name="trash" size={16} /> Remove connection</button>
            {c.enabled && <p className="muted small">Switch it off first.</p>}
          </Card>
          {removing && <Confirm title={`Remove ${c.name}?`} confirmLabel="Remove" danger match={c.id} busy={act.busy} onCancel={() => setRemoving(false)}
            onConfirm={() => act.run("Remove connection", () => del(`/gateway/connections/${id}`), () => go("connections")).then(() => setRemoving(false))}><p>This cannot be undone. Agents lose access at once.</p></Confirm>}
        </>
      )}

      {tab === "Activity" && <ConnectionActivity id={id} />}
      {tab === "Permissions" && info && <Permissions connection={c} info={info} />}
      {tab === "Settings" && info && <Settings key={c.revision} connection={c} config={data.config} info={info} onSaved={async () => { setResult(null); await load(); }} />}
      {tab === "Host setup" && c.type === "ssh" && <HostSetup connection={c} config={data.config} result={result} onTest={test} onChanged={load} />}
      {tab === "Rule tester" && info && <RuleTester connection={c} info={info} />}
    </>
  );
}

function ConnectionActivity({ id }: { id: string }) {
  const log = useLoad<AuditEvent[]>("/audit", d => d.events ?? [], []);
  const rows = [...log.data].reverse().filter(e => e.record.resourceId === id);
  return <Card title="Recent connection activity" actions={<button className="btn secondary" onClick={log.reload}>Refresh</button>}>
    <p className="muted small">Events in the available audit window that name this connection. Other administrative events remain in Audit.</p>
    {log.error && <Callout tone="danger">{log.error}</Callout>}
    {!log.loaded ? <p role="status">Loading activity…</p> : rows.length === 0 ? <Empty title="No matching events" /> : <table><thead><tr><th>Time (UTC)</th><th>Action</th><th>Identity</th><th>Result</th></tr></thead><tbody>{rows.map(e => <tr key={e.seq}><td>{when(e.timestamp)}</td><td><code>{e.record.tool}</code></td><td>{e.record.principalId ?? e.record.channel}</td><td>{e.record.authorization === "denied" ? "Refused" : e.record.outcome}</td></tr>)}</tbody></table>}
  </Card>;
}

// ---------- permissions ----------

function Permissions({ connection, info }: { connection: GatewayConnection; info: ConnectorInfo }) {
  const act = useAction();
  const grants = useLoad<GrantRow[]>(`/grants?connectionId=${connection.id}`, d => d.grants ?? [], []);
  const principals = useLoad<Principal[]>("/principals", d => d.principals ?? [], []);
  const [agent, setAgent] = useState("");
  const [operation, setOperation] = useState("*");
  const [mode, setMode] = useState<"allow" | "ask" | "deny">("allow");
  const [allowAll, setAllowAll] = useState(false);
  const [rawShell, setRawShell] = useState(false);
  const [duration, setDuration] = useState("");
  const [showEnded, setShowEnded] = useState(false);
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick(n => n + 1), 30000); return () => clearInterval(t); }, []);

  const chosen = agent || principals.data[0]?.id || "";
  const supportsRaw = info.type === "ssh";
  const unrestricted = (g: GrantRow) => g.allowAll && g.operation === "*";
  const add = (over: Partial<{ operation: string; mode: string; allowAll: boolean; rawShell: boolean; hours: number | null }> = {}) =>
    act.run("Add permission", () => post("/grants", { principalId: chosen, connectionId: connection.id, operation, mode, allowAll, rawShell: allowAll && rawShell, hours: duration ? Number(duration) : null, ...over }), grants.reload);
  const shown = grants.data.filter(g => showEnded || g.active);
  // Deleting removes the permission from the list for good. An ended or revoked one goes at once; one still in effect asks first, because the agent loses it immediately.
  const [deleting, setDeleting] = useState<GrantRow | null>(null);
  const remove = (g: GrantRow) => act.run("Delete permission", () => del(`/grants/${g.id}`), async () => { setDeleting(null); await grants.reload(); });

  return (
    <>
      <Card title="Who can do what">
        {grants.error && <Callout tone="danger">{grants.error}</Callout>}
        {principals.error && <Callout tone="danger">{principals.error}</Callout>}
        {!grants.loaded && <p role="status">Loading permissions…</p>}
        {shown.length === 0 ? <Empty icon="users" title="No agent has access"><p>Add a permission below. Until you do, no agent can see this connection.</p></Empty> : (
          <table>
            <thead><tr><th>Agent</th><th>Operation</th><th>What it means</th><th>Lasts</th><th></th></tr></thead>
            <tbody>{shown.map(g => (
              <tr key={g.id} className={g.active ? "" : "ended"}>
                <td><code>{g.principalId}</code></td>
                <td>{g.operation === "*" ? "all operations" : info.operations.find(o => o.name === g.operation)?.title ?? g.operation}</td>
                <td>{g.mode === "deny" ? <Badge tone="bad">refused</Badge> : g.mode === "ask" ? <Badge tone="info">asks you first</Badge> : g.allowAll ? <Badge tone="warn">{g.rawShell ? "unrestricted, raw shell" : "unrestricted"}</Badge> : <Badge tone="ok">allowed within the rules</Badge>}</td>
                <td>{g.active ? remaining(g.expiresAt) : g.revokedAt ? "revoked" : "ended"}</td>
                <td><div className="actions">
                  {g.active && <button className="btn ghost small" disabled={act.busy} onClick={() => act.run("Revoke", () => post(`/grants/${g.id}/revoke`), grants.reload)}>Revoke</button>}
                  <button className="btn ghost small" disabled={act.busy} aria-label={`Delete permission ${g.id}`} onClick={() => g.active ? setDeleting(g) : remove(g)}><Icon name="trash" size={14} /> Delete</button></div>
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
        <Check checked={showEnded} onChange={setShowEnded}>Show ended and revoked permissions</Check>
        {deleting && <Confirm title="Delete this permission?" confirmLabel="Delete" danger busy={act.busy} onCancel={() => setDeleting(null)} onConfirm={() => void remove(deleting)}>
          <p><code>{deleting.principalId}</code> loses it at once and it will no longer be listed. The audit history is kept.</p>
        </Confirm>}
        {shown.some(unrestricted) && <Callout tone="warn" title="Unrestricted access is active">Anything this connection's blocked rules do not refuse runs without asking you. Blocked rules still apply.</Callout>}
      </Card>

      <Card title="Give an agent time-limited, unrestricted access">
        <p>For when you want an agent to work freely for a while. It ends by itself. Blocked rules still apply.</p>
        <div className="row wrap">
          {TEMPORARY_CHOICES.map(t => <button key={t.hours} className="btn secondary" disabled={act.busy || !chosen} onClick={() => add({ operation: "*", mode: "allow", allowAll: true, rawShell: false, hours: t.hours })}>Allow all for {t.label}</button>)}
        </div>
        {principals.loaded && principals.data.length === 0 && <p className="muted small">There is no agent yet. Enroll one on the AI clients page.</p>}
      </Card>

      <Card title="Add a permission">
        <div className="grid">
          <Field label="Agent"><select aria-label="Agent" value={chosen} onChange={e => setAgent(e.target.value)}>{principals.data.map(p => <option key={p.id}>{p.id}</option>)}</select></Field>
          <Field label="Operation"><select aria-label="Operation" value={operation} onChange={e => setOperation(e.target.value)}><option value="*">All operations</option>{info.operations.map(o => <option key={o.name} value={o.name}>{o.title}{o.readOnly ? "" : ` (${o.risk})`}</option>)}</select></Field>
          <Field label="What happens" hint={mode === "allow" ? "Runs when the call matches this connection's allowed rules." : mode === "ask" ? "Always waits for a human, whatever the rules say." : "Refused, even when another permission allows it."}>
            <select aria-label="What happens" value={mode} onChange={e => { setMode(e.target.value as "allow" | "ask" | "deny"); if (e.target.value !== "allow") { setAllowAll(false); setRawShell(false); } }}>
              <option value="allow">Allow</option><option value="ask">Ask me first</option><option value="deny">Refuse</option>
            </select>
          </Field>
          <Field label="For how long" hint="Leave empty for until revoked."><input aria-label="Hours" inputMode="decimal" placeholder="hours, e.g. 2" value={duration} onChange={e => setDuration(e.target.value)} /></Field>
        </div>
        {mode === "allow" && <Check checked={allowAll} onChange={v => { setAllowAll(v); if (!v) setRawShell(false); }}>Unrestricted: allow everything that this connection's blocked rules do not refuse</Check>}
        {mode === "allow" && allowAll && supportsRaw && <Check checked={rawShell} onChange={setRawShell}>Also allow raw shell (pipes, redirection, command substitution). Blocked rules are searched for, but a shell can build commands no pattern sees.</Check>}
        {allowAll && <Callout tone="warn" title="Unrestricted">The agent will not need your approval for anything this connection allows. Prefer a time limit.</Callout>}
        <div className="row"><button className="btn primary" disabled={act.busy || !chosen || (duration !== "" && !(Number(duration) > 0))} onClick={() => add()}>Add permission</button></div>
      </Card>
    </>
  );
}

// ---------- settings and tester ----------

function Settings({ connection, config, info, onSaved }: { connection: GatewayConnection; config: any; info: ConnectorInfo; onSaved: () => Promise<void> }) {
  const act = useAction();
  const toast = useToast();
  const [name, setName] = useState(connection.name);
  const [d, setD] = useState<Draft>(() => draftFromConfig(info.type, config));
  const initial = useRef(d);
  const clearDirty = useUnsavedChanges(name !== connection.name || d !== initial.current);
  async function save() {
    let cfg: unknown;
    try { cfg = configOf(info.type, d); } catch { toast(false, "The configuration is not valid JSON."); return; }
    const secret = secretOf(info.type, d);
    setD(withoutSecrets);
    await act.run("Save", () => post(`/gateway/connections/${connection.id}`, { name: name.trim() || connection.id, config: cfg, secret }), async () => { clearDirty(); await onSaved(); });
  }
  const why = blocker(info, d, true);
  return (
    <Card title="Settings">
      <Field label="Name"><input aria-label="Name" value={name} onChange={e => setName(e.target.value)} /></Field>
      <Fields info={info} d={d} set={setD} editing />
      <div className="savebar">
        <button className="btn secondary" disabled={act.busy} onClick={() => { setName(connection.name); setD(initial.current); }}>Discard changes</button>
        <button className="btn primary" disabled={act.busy || !!why} onClick={save}>{act.running === "Save" ? <><Spinner label="Saving" />Saving…</> : "Save"}</button>
        <span className="muted small">{why ?? "Saving counts as a change: any approval that was waiting for the earlier version is cancelled."}</span>
      </div>
    </Card>
  );
}

function RuleTester({ connection, info }: { connection: GatewayConnection; info: ConnectorInfo }) {
  const act = useAction();
  const [operation, setOperation] = useState(info.operations[0]?.name ?? "");
  const [words, setWords] = useState("");
  const [json, setJson] = useState("{}");
  const [result, setResult] = useState<RuleCheckResult | null>(null);
  // Only an SSH command is typed as words; every other operation, typed SSH actions included, takes its arguments as JSON.
  const ssh = info.type === "ssh" && operation === "exec";
  const run = () => {
    let args: unknown;
    try { args = ssh ? { argv: words.replace(/\n+$/, "").split("\n") } : JSON.parse(json); } catch { return; }
    return act.run("Check", () => post<RuleCheckResult>(`/gateway/connections/${connection.id}/check`, { operation, arguments: args }), setResult);
  };
  const tone = (v: string): Tone => (v === "listed" ? "ok" : v === "blocked" ? "bad" : v === "review" ? "info" : "warn");
  const label = (v: string) => (v === "listed" ? "Runs at once" : v === "blocked" ? "Always refused" : v === "review" ? "A person decides every time" : "Needs your approval");
  return (
    <Card title="Rule tester">
      <p>Shows what would happen to a call, without running it.</p>
      <Field label="Operation"><select aria-label="Operation" value={operation} onChange={e => setOperation(e.target.value)}>{info.operations.map(o => <option key={o.name} value={o.name}>{o.title}</option>)}</select></Field>
      {ssh
        ? <Field label="Command words" hint="One word per line, the program first. This is exactly what an agent sends."><textarea aria-label="Command words" className="rules" rows={5} spellCheck={false} value={words} onChange={e => setWords(e.target.value)} /></Field>
        : <Field label="Arguments" hint="JSON"><textarea aria-label="Arguments" className="rules" rows={5} spellCheck={false} value={json} onChange={e => setJson(e.target.value)} /></Field>}
      <div className="row"><button className="btn primary" disabled={act.busy || (ssh && !words.trim())} onClick={run}>Check</button></div>
      {result && (
        <div className="verdict">
          <p><Badge tone={tone(result.verdict)}>{label(result.verdict)}</Badge> {result.reason && <span className="muted">{result.reason}</span>}</p>
          <pre>{result.summary}</pre>
          {result.verdict !== result.underAllowAll && <p className="muted small">With an unrestricted grant: {label(result.underAllowAll).toLowerCase()}.</p>}
          {result.verdict === "review" && <p className="muted small">This setting is Review: even an agent with an unrestricted grant waits for a person, and the approval covers this one request only.</p>}
        </div>
      )}
    </Card>
  );
}

// ---------- signing in to Google ----------

/** Starts Google's consent screen for a connection whose client id and secret are stored. */
function GoogleSignIn({ connection, info }: { connection: GatewayConnection; info: ConnectorInfo }) {
  const act = useAction();
  const redirect = oauthRedirectUri();
  const start = () => act.run("Sign in with Google", () => post<{ url: string }>("/oauth/start", { id: connection.id }), r => { browser.goTo(r.url); });
  return (
    <Card title="Google sign-in">
      <p>{info.title} needs your Google account's consent. The client you created in Google Cloud signs you in; PirateBrig keeps the resulting token inside the broker and never shows it to an agent.</p>
      <ol className="steps">
        <li>In Google Cloud, create an OAuth client of type <strong>Web application</strong> and enable the {info.type === "gmail" ? "Gmail" : "Google Drive"} API.</li>
        <li>Add this as an authorized redirect URI: <code>{redirect}</code></li>
        <li>Save its client ID and secret in this connection's settings, then sign in.</li>
      </ol>
      <div className="row"><button className="btn primary" disabled={act.busy || !connection.hasSecret} onClick={start}>Sign in with Google</button></div>
      {!connection.hasSecret && <p className="muted small">Save the client ID and secret first (Settings tab).</p>}
      <p className="muted small">Signing in again replaces the stored token. Google is asked only for the permissions you ticked in Settings.</p>
    </Card>
  );
}

/** Where Google returns to: finishes the sign-in with the one-time state and code, then opens the connection. */
export function OAuthCallbackPage({ params, go, done }: { params: OAuthReturn; go: Go; done: () => void }) {
  const toast = useToast();
  const [message, setMessage] = useState<string | null>(params.error ? `Google refused: ${params.error}.` : !params.state || !params.code ? "The address carries no sign-in to finish." : null);
  const [working, setWorking] = useState(!message);
  // The state is single-use, so the request is sent once even if the effect runs twice.
  const sent = useRef(false);
  useEffect(() => {
    if (message || sent.current) return;
    sent.current = true;
    void (async () => {
      const r = await post<{ id: string; authorized: boolean; scope?: string }>("/oauth/complete", { state: params.state, code: params.code });
      if (r.ok) { toast(true, "Signed in with Google."); done(); go("connections/" + encodeURIComponent(r.data.id)); }
      else { setMessage(describe(r)); setWorking(false); }
    })();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <>
      <PageHeader title="Signing in with Google" />
      {working && <p className="muted">Finishing the sign-in…</p>}
      {message && <Callout tone="danger">{message}</Callout>}
      {message && <div className="row"><button className="btn secondary" onClick={() => { done(); go("connections"); }}>Back to connections</button></div>}
    </>
  );
}
