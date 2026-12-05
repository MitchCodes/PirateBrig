// Connections: the list, the guided "new connection" flow, and the page for one connection.
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  del, get, post, loadInventory, describe, draftDocument, demoDocument, editFormFrom, editedDocument, bindingFor, pinFor, primaryEndpoint, isSsh, roleOn, hasLogs, slug, when, actor,
  EMPTY_DRAFT, FINGERPRINT, ID_PATTERN, LOG_SOURCES, PROVIDER_NAMES,
  type AuditEvent, type BrokerStatus, type Connection, type Credential, type Draft, type EditForm, type Inventory, type Principal, type ProbeResult, type Rule, type ServiceRow, type TestResult,
} from "../api";
import { Badge, Callout, Card, Check, Confirm, Empty, Field, Icon, PageHeader, Stepper, Tabs, useAction, useLoad, useToast, type Tone } from "../ui";

type Go = (path: string) => void;

// ---------- shared ----------

function useInventory() {
  const [inventory, setInventory] = useState<Inventory>({ resources: [], trustProfiles: [] });
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(async () => {
    const r = await loadInventory();
    if (r.ok) { setInventory(r.data); setError(null); } else setError(r.error.message);
    setLoaded(true);
  }, []);
  useEffect(() => { void reload(); }, [reload]);
  return { inventory, loaded, error, reload };
}

/** One line of judgement about a connection, from its state and the last check run in this page. */
export function judge(c: Connection, t?: TestResult): { tone: Tone; label: string } {
  if (!c.enabled && !t) return { tone: "muted", label: "Off" };
  if (!t) return { tone: "info", label: "Not checked" };
  if (!t.reachable) return { tone: "bad", label: "Unreachable" };
  if (t.hostKey === "failed") return { tone: "bad", label: "Host key mismatch" };
  if (t.credential === "missing") return { tone: "warn", label: "No credential" };
  if (t.credential === "unavailable") return { tone: "warn", label: "Credential unavailable" };
  if (t.authenticated === false) return { tone: "warn", label: "Login refused" };
  return c.enabled ? { tone: "ok", label: "Healthy" } : { tone: "ok", label: "Verified, off" };
}

const providerIcon = (c: Connection) => (primaryEndpoint(c)?.providerId === "fixture" ? "flask" : c.kind === "docker-host" ? "box" : "server");
const addressOf = (c: Connection) => { const e = primaryEndpoint(c); return e ? `${e.approvedAddresses?.[0] ?? e.hostname}:${e.port}` : "no endpoint"; };

function CheckRows({ result }: { result: TestResult }) {
  const row = (ok: boolean | null, label: string, detail: string) => (
    <li className={ok === null ? "skipped" : ok ? "done" : "failed"}><Icon name={ok === false ? "alert" : "check"} size={16} /> <strong>{label}</strong> <span>{detail}</span></li>
  );
  const keyOk = result.hostKey === "verified" ? true : result.hostKey === "failed" ? false : null;
  const login = result.credential === "not_needed" ? null : result.credential !== "bound" ? false : result.authenticated ?? null;
  return (
    <ul className="checklist">
      {row(result.reachable, "Reachable", result.reachable ? (result.latencyMs ? `answered in ${Math.round(result.latencyMs)} ms` : "answered") : "no answer on that address and port")}
      {row(keyOk, "Host key", keyOk === true ? "matches the pinned fingerprint" : keyOk === false ? "the host presented a different key than the pinned one" : "not checked without a login")}
      {row(login, "Login", result.credential === "not_needed" ? "not needed for this connection type" : result.credential === "missing" ? "no credential is bound" : result.credential === "unavailable" ? "the bound credential is revoked or expired" : login === true ? "accepted" : login === false ? "refused by the host" : "not attempted")}
    </ul>
  );
}

function ServicesEditor({ value, onChange }: { value: ServiceRow[]; onChange: (v: ServiceRow[]) => void }) {
  const set = (i: number, k: keyof ServiceRow, v: string) => onChange(value.map((s, j) => (j === i ? { ...s, [k]: v } : s)));
  return (
    <div className="rows">
      {value.map((s, i) => (
        <div className="row" key={i}>
          <input aria-label="Service name" placeholder="name, e.g. web" value={s.name} onChange={e => set(i, "name", e.target.value)} />
          <input aria-label="Systemd unit" placeholder="unit, e.g. nginx.service" value={s.unit} onChange={e => set(i, "unit", e.target.value)} />
          <button className="btn ghost small" aria-label="Remove service" onClick={() => onChange(value.filter((_, j) => j !== i))}><Icon name="trash" size={15} /></button>
        </div>
      ))}
      <button className="btn secondary small" onClick={() => onChange([...value, { name: "", unit: "" }])}><Icon name="plus" size={14} /> Add a service</button>
    </div>
  );
}

function CredentialSelect({ label, value, onChange, credentials, hint, optional }: { label: string; value: string; onChange: (v: string) => void; credentials: Credential[]; hint?: string; optional?: boolean }) {
  return (
    <Field label={label} hint={hint}>
      <select aria-label={label} value={value} onChange={e => onChange(e.target.value)}>
        <option value="">{optional ? "None" : "Choose…"}</option>
        {credentials.filter(c => c.status === "active").map(c => <option key={c.reference} value={c.reference}>{c.reference} ({c.kind})</option>)}
      </select>
    </Field>
  );
}

// ---------- list ----------

export function ConnectionsPage({ go }: { go: Go }) {
  const { inventory, loaded, error, reload } = useInventory();
  const rules = useLoad<Rule[]>("/policy", d => d.rules ?? [], []);
  const toast = useToast();
  const [results, setResults] = useState<Record<string, TestResult>>({});
  const [testing, setTesting] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  async function test(id: string) {
    setTesting(id);
    const r = await post<TestResult>(`/connections/${id}/test`);
    setTesting(null);
    if (r.ok) setResults(x => ({ ...x, [id]: r.data })); else toast(false, `Check ${id}: ${describe(r)}`);
  }
  async function testAll() { for (const c of inventory.resources) await test(c.id); }

  const shown = inventory.resources.filter(c => !filter || (c.id + " " + c.displayName + " " + (c.tags ?? []).join(" ")).toLowerCase().includes(filter.toLowerCase()));
  const identities = (c: Connection) => new Set(rules.data.filter(r => r.effect === "allow" && (r.resourceSelector === "id:" + c.id || r.resourceSelector === "*")).map(r => r.principalId)).size;

  return (
    <>
      <PageHeader title="Linux hosts" lead="Hosts managed through the reviewed helper: health, metrics, services, containers and planned restarts. For commands, files, mail and everything else, see Connections."
        actions={<>
          {inventory.resources.length > 0 && <button className="btn secondary" disabled={testing !== null} onClick={testAll}><Icon name="refresh" size={16} /> Check all</button>}
          <button className="btn primary" onClick={() => go("hosts/new")}><Icon name="plus" size={16} /> New connection</button>
        </>} />
      {error && <Callout tone="danger">{error}</Callout>}
      {inventory.resources.length > 3 && <input className="search" aria-label="Filter connections" placeholder="Filter by name, id or tag" value={filter} onChange={e => setFilter(e.target.value)} />}
      {loaded && inventory.resources.length === 0 && (
        <Empty icon="plug" title="No connections yet">
          <p>Add a host so your AI agents have something to look at. It takes a few minutes and nothing is switched on until you have verified it.</p>
          <button className="btn primary" onClick={() => go("hosts/new")}><Icon name="plus" size={16} /> New connection</button>
        </Empty>
      )}
      <div className="cards">
        {shown.map(c => {
          const j = judge(c, results[c.id]);
          const n = identities(c);
          return (
            <article key={c.id} className="conn" onClick={() => go("hosts/" + c.id)}>
              <header>
                <span className="conn-icon"><Icon name={providerIcon(c)} size={22} /></span>
                <div><h3>{c.displayName}</h3><code>{c.id}</code></div>
                <Badge tone={j.tone}>{j.label}</Badge>
              </header>
              <dl>
                <div><dt>Type</dt><dd>{PROVIDER_NAMES[primaryEndpoint(c)?.providerId ?? ""] ?? primaryEndpoint(c)?.providerId}</dd></div>
                <div><dt>Address</dt><dd>{addressOf(c)}</dd></div>
                <div><dt>Credential</dt><dd>{bindingFor(c, "observe") || (isSsh(c) ? "none" : "not needed")}</dd></div>
                <div><dt>Access</dt><dd>{n === 0 ? "no AI identity" : n === 1 ? "1 AI identity" : `${n} AI identities`}</dd></div>
              </dl>
              <footer onClick={e => e.stopPropagation()}>
                <button className="btn secondary small" disabled={testing !== null} onClick={() => test(c.id)}>{testing === c.id ? "Checking…" : "Check"}</button>
                <button className="btn ghost small" onClick={() => go("hosts/" + c.id)}>Open <Icon name="chevron" size={14} /></button>
              </footer>
            </article>
          );
        })}
      </div>
      <p className="muted small">A check connects to the host, compares its key with the pinned one and tries the bound credential. It changes nothing. <button className="link" onClick={reload}>Reload list</button></p>
    </>
  );
}

// ---------- new connection ----------

const STEPS = ["Type", "Details", "Authentication", "Host identity", "Access", "Review", "Verify"];
type AccessChoice = Record<string, { role: "none" | "observer" | "operator"; logs: boolean }>;

export function NewConnectionPage({ go, status }: { go: Go; status: BrokerStatus | null }) {
  const act = useAction();
  const toast = useToast();
  const { inventory } = useInventory();
  const credentials = useLoad<Credential[]>("/credentials", d => d.credentials ?? [], []);
  const principals = useLoad<Principal[]>("/principals", d => d.principals ?? [], []);
  const [step, setStep] = useState(0);
  const [d, setD] = useState<Draft>(EMPTY_DRAFT);
  const [idTouched, setIdTouched] = useState(false);
  const [newCred, setNewCred] = useState({ use: false, reference: "", kind: "ssh-private-key", username: "", secret: "" });
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [access, setAccess] = useState<AccessChoice>({});
  const [newIdentity, setNewIdentity] = useState("");
  const [preview, setPreview] = useState<string | null>(null);
  const [result, setResult] = useState<TestResult | null>(null);
  const [demoId, setDemoId] = useState("demo-linux-01");

  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => { setD(x => ({ ...x, [k]: v })); setPreview(null); };
  const demoAvailable = !!status?.providers.includes("fixture");
  const taken = (id: string) => inventory.resources.some(r => r.id === id);
  const idError = !d.id ? null : !ID_PATTERN.test(d.id) ? "Lower-case letters, digits and dashes; 2 to 63 characters." : taken(d.id) ? "A connection with this id already exists." : null;
  const fingerprint = d.fingerprint.trim();
  const fetched = !!d.fetchedFingerprint && d.fetchedFingerprint === fingerprint;

  const canContinue = [
    true,
    !!d.id && !idError && !!d.address.trim() && Number(d.port) > 0 && Number(d.port) < 65536,
    newCred.use ? !!newCred.reference && !!newCred.username && !!newCred.secret : !!d.observeCredential,
    FINGERPRINT.test(fingerprint) && (!fetched || confirmed),
    true,
    true,
  ][step] ?? true;

  async function next() {
    if (step === 2 && newCred.use) {
      // The secret goes to the broker now and leaves this page; the connection then refers to it by name only.
      const body = { reference: newCred.reference, kind: newCred.kind, username: newCred.username, secret: newCred.secret };
      setNewCred(c => ({ ...c, secret: "" }));
      const r = await act.run("Register credential", () => post("/credentials", body));
      if (!r.ok) return;
      setD(x => ({ ...x, observeCredential: body.reference }));
      setNewCred(c => ({ ...c, use: false }));
      await credentials.reload();
    }
    if (step === 4) {
      const r = await post("/inventory/preview", { document: draftDocument(d) });
      setPreview(r.ok ? `The broker will add ${r.data.added.join(", ") || "nothing"} and change ${r.data.changed.join(", ") || "nothing"}.` : null);
      if (!r.ok) { toast(false, "The broker would not accept this connection: " + describe(r)); return; }
    }
    setStep(s => s + 1);
  }

  async function fetchKey() {
    setConfirmed(false);
    const r = await act.run("Fetch host key", () => post<ProbeResult>("/connections/probe", { address: d.address.trim(), port: Number(d.port) || 22 }));
    if (!r.ok) return;
    setProbe(r.data);
    if (r.data.fingerprint) setD(x => ({ ...x, fingerprint: r.data.fingerprint!, fetchedFingerprint: r.data.fingerprint! }));
  }

  async function create() {
    const made = await act.run("Create connection", () => post("/inventory/import", { document: draftDocument(d) }));
    if (!made.ok) return;
    if (newIdentity.trim()) {
      const added = await post("/principals", { id: newIdentity.trim(), sid: status?.agentIdentities?.[0] });
      if (!added.ok) toast(false, "Create identity: " + describe(added));
    }
    for (const [principalId, choice] of Object.entries(access)) {
      if (choice.role === "none") continue;
      const g = await post("/policy/grant", { principalId, role: choice.role, resourceSelector: "id:" + d.id, includeLogs: choice.logs });
      if (!g.ok) toast(false, `Grant to ${principalId}: ${describe(g)}`);
    }
    setStep(6);
    await verify();
  }

  async function verify() {
    const r = await post<TestResult>(`/connections/${d.id}/test`);
    if (r.ok) setResult(r.data); else toast(false, "Check: " + describe(r));
  }

  const verified = result && judge({ ...({} as Connection), id: d.id, enabled: false }, result).tone === "ok";
  const identities = [...principals.data.map(p => p.id), ...(newIdentity.trim() && !principals.data.some(p => p.id === newIdentity.trim()) ? [newIdentity.trim()] : [])];
  const choice = (id: string) => access[id] ?? { role: "none" as const, logs: false };

  return (
    <>
      <PageHeader title="New Linux host" back={{ label: "Linux hosts", onClick: () => go("hosts") }} />
      {step > 0 && <Stepper steps={STEPS.slice(1)} current={step - 1} />}

      {step === 0 && (
        <div className="cards types">
          <button className="type" onClick={() => { set("docker", false); setStep(1); }}>
            <Icon name="server" size={28} /><h3>Linux host</h3><p>Health, metrics, systemd services and processes over SSH.</p>
          </button>
          <button className="type" onClick={() => { set("docker", true); setStep(1); }}>
            <Icon name="box" size={28} /><h3>Docker host</h3><p>A Linux host over SSH, plus its containers, their state and resource use.</p>
          </button>
          <div className={"type" + (demoAvailable ? "" : " disabled")}>
            <Icon name="flask" size={28} /><h3>Demo host</h3><p>A synthetic host that never touches the network. Good for trying things out.</p>
            {demoAvailable ? (
              <div className="row">
                <input aria-label="Demo connection id" value={demoId} onChange={e => setDemoId(slug(e.target.value))} />
                <button className="btn secondary small" disabled={act.busy || !ID_PATTERN.test(demoId) || taken(demoId)} onClick={() => act.run("Add demo connection", () => post("/inventory/import", { document: demoDocument(demoId) }), () => go("hosts/" + demoId))}>Add</button>
              </div>
            ) : <small>Turn on the demo provider under Settings to use this.</small>}
          </div>
        </div>
      )}

      {step === 1 && (
        <Card title="Details">
          <div className="grid">
            <Field label="Name"><input aria-label="Name" value={d.name} onChange={e => { set("name", e.target.value); if (!idTouched) setD(x => ({ ...x, id: slug(e.target.value) })); }} placeholder="e.g. Media server" autoFocus /></Field>
            <Field label="Id" hint="How the AI and the audit log refer to it. It cannot be changed later." error={idError}><input aria-label="Id" value={d.id} onChange={e => { setIdTouched(true); set("id", e.target.value); }} /></Field>
            <Field label="IP address" hint="An address, not a name, so nothing depends on DNS."><input aria-label="IP address" value={d.address} onChange={e => { set("address", e.target.value); setProbe(null); }} placeholder="192.168.1.20" /></Field>
            <Field label="SSH port"><input aria-label="SSH port" inputMode="numeric" value={d.port} onChange={e => { set("port", e.target.value); setProbe(null); }} /></Field>
            <Field label="Importance" hint="Shown to the AI as context."><select aria-label="Importance" value={d.criticality} onChange={e => set("criticality", e.target.value)}><option>low</option><option>normal</option><option>high</option><option>critical</option></select></Field>
            <Field label="Tags" hint="Comma separated. Access rules can target a tag."><input aria-label="Tags" value={d.tags} onChange={e => set("tags", e.target.value)} placeholder="media, lab" /></Field>
          </div>
          <h3>What the broker may look at</h3>
          <Check checked={d.docker} onChange={v => set("docker", v)}>Docker containers</Check>
          <Check checked={d.processes} onChange={v => set("processes", v)}>Running processes (names and resource use, never command lines)</Check>
          <Check checked={d.changes} onChange={v => set("changes", v)}>Allow planned changes such as restarting a service or container. Each one still needs your approval.</Check>
          <h3>Services to watch</h3>
          <p className="muted small">Only the systemd units you list here can be read or restarted.</p>
          <ServicesEditor value={d.services} onChange={v => set("services", v)} />
          <Callout tone="info">The host needs the small reviewed helper programs installed by hand, by you and not by an agent, before the broker can read it: copy them to the host owned by root, and pin the broker's key to them as forced commands. For a host you want agents to manage, add it as an SSH connection instead: your own AI agent can set it up from the steps on its Host setup tab.</Callout>
        </Card>
      )}

      {step === 2 && (
        <Card title="Authentication">
          <p>The broker logs in with a credential it keeps encrypted. The AI never sees it.</p>
          <div className="segmented">
            <button className={!newCred.use ? "active" : ""} onClick={() => setNewCred(c => ({ ...c, use: false }))}>Use a stored credential</button>
            <button className={newCred.use ? "active" : ""} onClick={() => setNewCred(c => ({ ...c, use: true, reference: c.reference || "cred-" + d.id }))}>Add a new one</button>
          </div>
          {!newCred.use ? (
            <div className="grid">
              <CredentialSelect label="Credential for reading" value={d.observeCredential} onChange={v => set("observeCredential", v)} credentials={credentials.data} hint={credentials.data.length === 0 ? "None stored yet. Choose “Add a new one”." : undefined} />
              {d.changes && <CredentialSelect label="Credential for changes" optional value={d.operateCredential} onChange={v => set("operateCredential", v)} credentials={credentials.data} hint="A separate key, so the reading key can never change anything." />}
            </div>
          ) : (
            <>
              <div className="grid">
                <Field label="Reference" hint="A name for this credential."><input aria-label="Reference" value={newCred.reference} onChange={e => setNewCred({ ...newCred, reference: e.target.value })} /></Field>
                <Field label="Kind"><select aria-label="Kind" value={newCred.kind} onChange={e => setNewCred({ ...newCred, kind: e.target.value })}><option value="ssh-private-key">SSH private key</option><option value="password">Password</option></select></Field>
                <Field label="Username on the host"><input aria-label="Username on the host" value={newCred.username} onChange={e => setNewCred({ ...newCred, username: e.target.value })} /></Field>
              </div>
              <Field label="Secret" hint="Paste the private key or password. It is sent to the broker when you continue and cleared from this page.">
                <textarea aria-label="Secret" className="secret" autoComplete="off" spellCheck={false} rows={4} value={newCred.secret} onChange={e => setNewCred({ ...newCred, secret: e.target.value })} />
              </Field>
            </>
          )}
        </Card>
      )}

      {step === 3 && (
        <Card title="Host identity">
          <p>The broker only talks to a host that proves it holds this key. That is what stops another machine from standing in for it.</p>
          <div className="row">
            <button className="btn secondary" disabled={act.busy} onClick={fetchKey}><Icon name="refresh" size={16} /> Fetch the key from {d.address.trim() || "the host"}</button>
          </div>
          {probe && !probe.reachable && <Callout tone="warn">Nothing answered as SSH on {probe.address}:{probe.port}. Check the address and port, or enter the fingerprint by hand.</Callout>}
          <Field label="Host key fingerprint" hint="SHA256:… as printed by the host." error={fingerprint && !FINGERPRINT.test(fingerprint) ? "That is not a SHA256 fingerprint." : null}>
            <input aria-label="Host key fingerprint" value={d.fingerprint} onChange={e => { set("fingerprint", e.target.value); setConfirmed(false); }} />
          </Field>
          {fetched && (
            <Callout tone="warn" title="Compare before you continue">
              <p>This came from the network, so it proves nothing by itself. On the host, run:</p>
              <p><code>ssh-keygen -lf /etc/ssh/ssh_host_{(probe?.algorithm ?? "ssh-ed25519").replace("ssh-", "").replace("ecdsa-sha2-nistp256", "ecdsa")}_key.pub</code></p>
              <p>and check that it prints the same fingerprint ({probe?.algorithm}).</p>
              <Check checked={confirmed} onChange={setConfirmed}>I compared it with what the host itself shows, and it matches</Check>
            </Callout>
          )}
        </Card>
      )}

      {step === 4 && (
        <Card title="Access">
          <p>Choose which AI identities may use this connection. With no access, the AI cannot see that it exists.</p>
          {identities.length === 0 && <Callout tone="info">No AI identity exists yet. Name one below; you can connect your AI client to it on the AI clients page.</Callout>}
          <table>
            <thead><tr><th>AI identity</th><th>Access</th><th>Logs</th></tr></thead>
            <tbody>{identities.map(id => (
              <tr key={id}>
                <td><code>{id}</code></td>
                <td><select aria-label={`Access for ${id}`} value={choice(id).role} onChange={e => setAccess({ ...access, [id]: { ...choice(id), role: e.target.value as any } })}>
                  <option value="none">None</option><option value="observer">Observer: read only</option><option value="operator">Operator: read, and plan changes</option>
                </select></td>
                <td><Check checked={choice(id).logs} disabled={choice(id).role === "none"} onChange={v => setAccess({ ...access, [id]: { ...choice(id), logs: v } })}>Read logs</Check></td>
              </tr>
            ))}</tbody>
          </table>
          <Field label="Add an AI identity" hint="Optional. It stands for the account your AI client connects as."><input aria-label="Add an AI identity" value={newIdentity} onChange={e => setNewIdentity(slug(e.target.value))} placeholder="agent" /></Field>
          <p className="muted small">Logs can contain sensitive data and are sent to your AI provider. Log sources are also off per connection until you turn them on.</p>
        </Card>
      )}

      {step === 5 && (
        <Card title="Review">
          <dl className="facts">
            <div><dt>Name</dt><dd>{d.name || d.id} <code>{d.id}</code></dd></div>
            <div><dt>Address</dt><dd>{d.address.trim()}:{d.port}</dd></div>
            <div><dt>Reads</dt><dd>health, metrics, services{d.docker ? ", containers" : ""}{d.processes ? ", processes" : ""}</dd></div>
            <div><dt>Changes</dt><dd>{d.changes ? "allowed after your approval" : "not allowed"}</dd></div>
            <div><dt>Credential</dt><dd>{d.observeCredential}{d.operateCredential ? `, changes with ${d.operateCredential}` : ""}</dd></div>
            <div><dt>Host key</dt><dd><code>{fingerprint}</code> ({fetched ? "fetched and confirmed" : "entered by hand"})</dd></div>
            <div><dt>Access</dt><dd>{Object.entries(access).filter(([, c]) => c.role !== "none").map(([id, c]) => `${id}: ${c.role}${c.logs ? " with logs" : ""}`).join("; ") || "nobody yet"}</dd></div>
          </dl>
          {preview && <p className="muted">{preview}</p>}
          <Callout tone="info">The connection is created switched off. The next step checks it, and you switch it on when the check passes.</Callout>
        </Card>
      )}

      {step === 6 && (
        <Card title="Verify">
          {!result ? <p>Checking the connection…</p> : <CheckRows result={result} />}
          {result && !verified && <Callout tone="warn">The check did not pass, so the connection stays off. Fix the problem on its page and check again.</Callout>}
          <div className="row">
            <button className="btn secondary" disabled={act.busy} onClick={verify}><Icon name="refresh" size={16} /> Check again</button>
            {verified && <button className="btn primary" disabled={act.busy} onClick={() => act.run("Enable connection", () => post(`/resources/${d.id}/enabled`, { enabled: true }), () => go("hosts/" + d.id))}>Switch on</button>}
            <button className="btn ghost" onClick={() => go("hosts/" + d.id)}>Open connection</button>
          </div>
        </Card>
      )}

      {step > 0 && step < 6 && (
        <div className="row wizard-actions">
          <button className="btn secondary" onClick={() => setStep(s => s - 1)}>Back</button>
          {step < 5 ? <button className="btn primary" disabled={!canContinue || act.busy} onClick={next}>Continue</button>
            : <button className="btn primary" disabled={act.busy} onClick={create}>Create connection</button>}
        </div>
      )}
    </>
  );
}

// ---------- one connection ----------

const DETAIL_TABS = ["Overview", "Settings", "Host key", "Access", "Logs", "Activity"] as const;

export function ConnectionPage({ id, go }: { id: string; go: Go }) {
  const act = useAction();
  const { inventory, loaded, reload } = useInventory();
  const credentials = useLoad<Credential[]>("/credentials", d => d.credentials ?? [], []);
  const principals = useLoad<Principal[]>("/principals", d => d.principals ?? [], []);
  const rules = useLoad<Rule[]>("/policy", d => d.rules ?? [], []);
  const [tab, setTab] = useState<(typeof DETAIL_TABS)[number]>("Overview");
  const [result, setResult] = useState<TestResult | null>(null);
  const [removing, setRemoving] = useState(false);

  const c = inventory.resources.find(r => r.id === id);
  if (!loaded) return <p>Loading…</p>;
  if (!c) return <><PageHeader title="Connection not found" back={{ label: "Linux hosts", onClick: () => go("hosts") }} /><Empty title="There is no connection with this id" /></>;

  const j = judge(c, result ?? undefined);
  const check = () => act.run("Check", () => post<TestResult>(`/connections/${c.id}/test`), setResult);
  const toggle = () => act.run(c.enabled ? "Switch off" : "Switch on", () => post(`/resources/${c.id}/enabled`, { enabled: !c.enabled }), reload);

  return (
    <>
      <PageHeader title={c.displayName} back={{ label: "Linux hosts", onClick: () => go("hosts") }}
        lead={<><code>{c.id}</code> · {PROVIDER_NAMES[primaryEndpoint(c)?.providerId ?? ""] ?? primaryEndpoint(c)?.providerId} · {addressOf(c)} <Badge tone={j.tone}>{j.label}</Badge></>}
        actions={<>
          <button className="btn secondary" disabled={act.busy} onClick={check}><Icon name="refresh" size={16} /> Check</button>
          <button className={"btn " + (c.enabled ? "secondary" : "primary")} disabled={act.busy} onClick={toggle}>{c.enabled ? "Switch off" : "Switch on"}</button>
        </>} />
      <Tabs tabs={DETAIL_TABS} value={tab} onChange={setTab} />

      {tab === "Overview" && (
        <>
          <Card title="Last check">{result ? <CheckRows result={result} /> : <p className="muted">Not checked in this session. A check connects, compares the host key and tries the credential; it changes nothing.</p>}</Card>
          <Card title="Facts">
            <dl className="facts">
              <div><dt>State</dt><dd>{c.enabled ? "On: AI identities with access can use it" : "Off: nothing can use it"}</dd></div>
              <div><dt>Importance</dt><dd>{c.criticality}</dd></div>
              <div><dt>Tags</dt><dd>{(c.tags ?? []).join(", ") || "none"}</dd></div>
              <div><dt>Reads</dt><dd>{(c.requestedCapabilities ?? []).filter(x => !x.endsWith(".control")).join(", ")}</dd></div>
              <div><dt>Changes</dt><dd>{(c.requestedCapabilities ?? []).some(x => x.endsWith(".control")) ? "allowed after approval" : "not allowed"}</dd></div>
              <div><dt>Services</dt><dd>{(c.services ?? []).map(s => `${s.name} (${s.unit})`).join(", ") || "none listed"}</dd></div>
              <div><dt>Credentials</dt><dd>{bindingFor(c, "observe") || (isSsh(c) ? "none" : "not needed")}{bindingFor(c, "operate") ? `; changes with ${bindingFor(c, "operate")}` : ""}</dd></div>
            </dl>
          </Card>
          <Card title="Remove this connection" tone="danger">
            <p>Removes the connection, its services, its access rules and its host key pin. The audit history is kept. It has to be switched off first and have no plan or operation in progress.</p>
            <button className="btn danger" disabled={c.enabled || act.busy} onClick={() => setRemoving(true)}><Icon name="trash" size={16} /> Remove connection</button>
            {c.enabled && <p className="muted small">Switch it off first.</p>}
          </Card>
          {removing && (
            <Confirm title={`Remove ${c.displayName}?`} confirmLabel="Remove" danger match={c.id} busy={act.busy} onCancel={() => setRemoving(false)}
              onConfirm={() => act.run("Remove connection", () => del(`/connections/${c.id}`), () => go("hosts")).then(() => setRemoving(false))}>
              <p>This cannot be undone. AI identities lose access to it immediately.</p>
            </Confirm>
          )}
        </>
      )}

      {tab === "Settings" && <EditPanel key={c.id + JSON.stringify(c)} c={c} credentials={credentials.data} onSaved={reload} />}
      {tab === "Host key" && <HostKeyPanel c={c} inventory={inventory} onChanged={reload} />}
      {tab === "Access" && <AccessPanel c={c} principals={principals.data} rules={rules.data} onChanged={rules.reload} />}
      {tab === "Logs" && <LogsPanel c={c} />}
      {tab === "Activity" && <ActivityPanel c={c} />}
    </>
  );
}

function EditPanel({ c, credentials, onSaved }: { c: Connection; credentials: Credential[]; onSaved: () => Promise<void> }) {
  const act = useAction();
  const [f, setF] = useState<EditForm>(() => editFormFrom(c));
  const [preview, setPreview] = useState<string | null>(null);
  const set = <K extends keyof EditForm>(k: K, v: EditForm[K]) => { setF(x => ({ ...x, [k]: v })); setPreview(null); };
  const document = useMemo(() => (primaryEndpoint(c) ? editedDocument(c, f) : null), [c, f]);
  if (!document) return <Callout tone="warn">This connection has no endpoint to edit.</Callout>;
  const ssh = isSsh(c);

  return (
    <Card title="Settings">
      <div className="grid">
        <Field label="Name"><input aria-label="Name" value={f.name} onChange={e => set("name", e.target.value)} /></Field>
        <Field label="IP address"><input aria-label="IP address" value={f.address} onChange={e => set("address", e.target.value)} /></Field>
        <Field label="Port"><input aria-label="Port" inputMode="numeric" value={f.port} onChange={e => set("port", e.target.value)} /></Field>
        <Field label="Importance"><select aria-label="Importance" value={f.criticality} onChange={e => set("criticality", e.target.value)}><option>low</option><option>normal</option><option>high</option><option>critical</option></select></Field>
        <Field label="Tags"><input aria-label="Tags" value={f.tags} onChange={e => set("tags", e.target.value)} /></Field>
      </div>
      <Check checked={f.docker} onChange={v => set("docker", v)}>Docker containers</Check>
      <Check checked={f.processes} onChange={v => set("processes", v)}>Running processes</Check>
      <Check checked={f.changes} onChange={v => set("changes", v)}>Allow planned changes (each still needs your approval)</Check>
      <h3>Services to watch</h3>
      <ServicesEditor value={f.services} onChange={v => set("services", v)} />
      {ssh && (
        <>
          <h3>Credentials</h3>
          <div className="grid">
            <CredentialSelect label="Credential for reading" value={f.observeCredential} onChange={v => set("observeCredential", v)} credentials={credentials} />
            <CredentialSelect label="Credential for changes" optional value={f.operateCredential} onChange={v => set("operateCredential", v)} credentials={credentials} />
          </div>
        </>
      )}
      <p className="muted small">Saving never changes the pinned host key. Use the Host key tab for that.</p>
      <div className="row">
        <button className="btn secondary" disabled={act.busy} onClick={() => act.run("Preview", () => post("/inventory/preview", { document }), (r: any) => setPreview(r.changed.length ? `The broker will change ${r.changed.join(", ")}.` : "Nothing would change."))}>Preview changes</button>
        <button className="btn primary" disabled={act.busy || !preview} onClick={() => act.run("Save", () => post("/inventory/import", { document }), onSaved)}>Save</button>
      </div>
      {preview && <p className="muted">{preview}</p>}
    </Card>
  );
}

function HostKeyPanel({ c, inventory, onChanged }: { c: Connection; inventory: Inventory; onChanged: () => Promise<void> }) {
  const act = useAction();
  const pin = pinFor(c, inventory.trustProfiles);
  const e = primaryEndpoint(c);
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const [replacement, setReplacement] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [asking, setAsking] = useState(false);
  if (!pin || !e) return <Callout tone="info">This connection has no host key pin.</Callout>;
  const current = pin.fingerprints[0] ?? "";
  const differs = probe?.fingerprint && probe.fingerprint !== current;
  const value = replacement.trim();

  return (
    <>
      <Card title="Pinned host key">
        <dl className="facts">
          <div><dt>Fingerprint</dt><dd><code>{pin.fingerprints.join(", ")}</code></dd></div>
          <div><dt>How it was obtained</dt><dd>{pin.provenance === "fetched-and-confirmed" ? "fetched by the broker and confirmed by the administrator" : pin.provenance ?? "entered by the administrator"}</dd></div>
        </dl>
        {isSsh(c) && <button className="btn secondary" disabled={act.busy} onClick={() => act.run("Fetch host key", () => post<ProbeResult>("/connections/probe", { address: e.approvedAddresses[0], port: e.port }), r => { setProbe(r); if (r.fingerprint && r.fingerprint !== current) setReplacement(r.fingerprint); })}><Icon name="refresh" size={16} /> See what the host presents now</button>}
        {probe && !probe.reachable && <Callout tone="warn">Nothing answered as SSH on {probe.address}:{probe.port}.</Callout>}
        {probe?.fingerprint && !differs && <Callout tone="info">The host presents the pinned key. Nothing to do.</Callout>}
        {differs && <Callout tone="danger" title="The host presents a different key">It shows <code>{probe!.fingerprint}</code>. If you did not rebuild the host or rotate its key yourself, do not accept this: something else may be answering on that address.</Callout>}
      </Card>
      {isSsh(c) && (
        <Card title="Replace the pin" tone="warn">
          <p>Only after you rebuilt the host or rotated its key, and read the new fingerprint on the host itself.</p>
          <Field label="New fingerprint" error={value && !FINGERPRINT.test(value) ? "That is not a SHA256 fingerprint." : null}><input aria-label="New fingerprint" value={replacement} onChange={ev => { setReplacement(ev.target.value); setConfirmed(false); }} /></Field>
          <Check checked={confirmed} onChange={setConfirmed}>I read this fingerprint on the host itself</Check>
          <button className="btn danger" disabled={act.busy || !FINGERPRINT.test(value) || value === current || !confirmed} onClick={() => setAsking(true)}>Replace the pinned key</button>
          {asking && (
            <Confirm title="Replace the pinned host key?" confirmLabel="Replace" danger busy={act.busy} onCancel={() => setAsking(false)}
              onConfirm={() => act.run("Replace host key pin", () => post(`/trust/${pin.id}/rotate`, { fingerprints: [value], provenance: probe?.fingerprint === value ? "fetched-and-confirmed" : "admin-entered" }), async () => { setReplacement(""); setProbe(null); setConfirmed(false); await onChanged(); }).then(() => setAsking(false))}>
              <p>From now on the broker will trust <code>{value}</code> and refuse the old key.</p>
            </Confirm>
          )}
        </Card>
      )}
    </>
  );
}

function AccessPanel({ c, principals, rules, onChanged }: { c: Connection; principals: Principal[]; rules: Rule[]; onChanged: () => Promise<void> }) {
  const act = useAction();
  const [logs, setLogs] = useState<Record<string, boolean>>({});
  const own = rules.filter(r => r.resourceSelector === "id:" + c.id);

  async function setRole(principalId: string, role: string) {
    // Replacing a grant means removing this connection's rules for that identity, then granting the chosen role.
    for (const r of own.filter(x => x.principalId === principalId)) await del(`/policy/${r.id}`);
    if (role === "none") { await onChanged(); return; }
    await act.run("Grant", () => post("/policy/grant", { principalId, role, resourceSelector: "id:" + c.id, includeLogs: logs[principalId] ?? hasLogs(rules, principalId, c.id) }), onChanged);
  }

  return (
    <Card title="Who can use this connection">
      {principals.length === 0 ? <Empty icon="users" title="No AI identities yet"><p>Create one on the Access page.</p></Empty> : (
        <table>
          <thead><tr><th>AI identity</th><th>Access</th><th>Logs</th><th></th></tr></thead>
          <tbody>{principals.map(p => {
            const role = roleOn(rules, p.id, c.id);
            const wide = rules.some(r => r.principalId === p.id && r.resourceSelector === "*");
            return (
              <tr key={p.id}>
                <td><code>{p.id}</code>{p.status !== "active" && <Badge tone="muted">disabled</Badge>}</td>
                <td><select aria-label={`Access for ${p.id}`} value={role} disabled={act.busy} onChange={e => setRole(p.id, e.target.value)}>
                  <option value="none">None</option><option value="observer">Observer: read only</option><option value="operator">Operator: read, and plan changes</option>
                </select></td>
                <td><Check checked={logs[p.id] ?? hasLogs(rules, p.id, c.id)} disabled={role === "none"} onChange={v => { setLogs({ ...logs, [p.id]: v }); }}>Read logs</Check></td>
                <td>{role !== "none" && (logs[p.id] ?? hasLogs(rules, p.id, c.id)) !== hasLogs(rules, p.id, c.id) && <button className="btn secondary small" onClick={() => setRole(p.id, role)}>Apply</button>}{wide && <span className="muted small">also has rules for every connection</span>}</td>
              </tr>
            );
          })}</tbody>
        </table>
      )}
      <p className="muted small">Operators can ask for changes; every change still waits for your approval. Individual rules are on the Access page.</p>
    </Card>
  );
}

function LogsPanel({ c }: { c: Connection }) {
  const act = useAction();
  const state = useLoad<Record<string, boolean>>(`/connections/${c.id}/logs`, d => d.sources ?? {}, {});
  const names: Record<string, string> = { system: "System journal", container: "Container output", service: "Service journal" };
  return (
    <Card title="Log sources">
      <p>Free-form log text can carry secrets and is sent to your AI provider when the AI reads it. Every source is off until you turn it on, and the AI identity also needs log access.</p>
      {LOG_SOURCES.map(s => (
        <div className="toggle-row" key={s}>
          <div><strong>{names[s]}</strong><span className="muted small"> {s}</span></div>
          <Badge tone={state.data[s] ? "warn" : "muted"}>{state.data[s] ? "On" : "Off"}</Badge>
          <button className="btn secondary small" disabled={act.busy} onClick={() => act.run(state.data[s] ? "Turn off" : "Turn on", () => post("/logpolicy", { resourceId: c.id, source: s, enabled: !state.data[s] }), state.reload)}>{state.data[s] ? "Turn off" : "Turn on"}</button>
        </div>
      ))}
    </Card>
  );
}

function ActivityPanel({ c }: { c: Connection }) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  useEffect(() => { void get("/audit").then(r => { if (r.ok) setEvents((r.data.events ?? []).filter((e: AuditEvent) => e.record.resourceId === c.id)); }); }, [c.id]);
  return (
    <Card title="Activity in the last 24 hours">
      {events.length === 0 ? <p className="muted">Nothing recorded for this connection.</p> : (
        <table>
          <thead><tr><th>Time (UTC)</th><th>Who</th><th>Action</th><th>Result</th></tr></thead>
          <tbody>{[...events].reverse().slice(0, 100).map(e => (
            <tr key={e.seq}><td>{when(e.timestamp)}</td><td>{actor(e)}</td><td><code>{e.record.tool}</code></td><td><Badge tone={e.record.outcome === "success" ? "ok" : e.record.authorization === "denied" ? "bad" : "warn"}>{e.record.outcome}</Badge></td></tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}
