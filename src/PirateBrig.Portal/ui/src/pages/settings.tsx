// Broker settings, the startup file, the administrator password and the security summary.
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { get, post, PASSWORD_MIN, type AuthState, type BootstrapState, type BrokerStatus, type SettingsData } from "../api";
import { Badge, Callout, Card, Check, Field, PageHeader, PasswordInput, useUnsavedChanges, useAction } from "../ui";

const SETTING_LABELS: Record<string, string> = {
  maxGlobalReads: "Reads running at once, all connections",
  maxReadsPerResource: "Reads running at once, per connection",
  maxQueuedReads: "Reads allowed to wait",
  observationDeadlineSeconds: "Time limit for one read (seconds)",
  connectDeadlineSeconds: "Time limit to connect (seconds)",
  healthCacheSeconds: "Reuse a health result for (seconds)",
  denialsPerMinute: "Refusals per minute before an identity is slowed",
  auditRetentionDays: "Keep audit records for (days)",
};

export function SettingsPage({ state, status, auth, refresh }: { state: BootstrapState; status: BrokerStatus | null; auth: AuthState; refresh: () => Promise<void> }) {
  return (
    <>
      <PageHeader title="Settings" />
      <Security state={state} status={status} auth={auth} />
      <BrokerSettings />
      {(state.mode === "local" || state.mode === undefined) && <StartupFile state={state} refresh={refresh} />}
      <ChangePassword refresh={refresh} />
    </>
  );
}

function Security({ state, status, auth }: { state: BootstrapState; status: BrokerStatus | null; auth: AuthState }) {
  const single = status?.isolation === "single-account";
  return (
    <Card title="Security">
      <dl className="facts">
        <div><dt>Mode</dt><dd>{single ? <Badge tone="warn">Local: one account</Badge> : <Badge tone="ok">Separated accounts</Badge>} {state.mode === "container" ? "Docker container" : state.mode === "server" ? "server installation" : "this PC"} on {status?.platform ?? state.platform}</dd></div>
        <div><dt>Credential storage</dt><dd>{status?.credentialBackend === "aes-gcm-key-file" ? "encrypted with a key file only the broker account can read" : "encrypted by Windows for the broker's account (DPAPI)"}</dd></div>
        <div><dt>Configuration seal</dt><dd>{auth.sealStatus === "modified" ? <Badge tone="bad">changed outside this portal</Badge> : <Badge tone="ok">intact</Badge>}</dd></div>
        <div><dt>HTTPS gateway</dt><dd>{status?.gateway === "enabled" ? "enabled" : "off"}</dd></div>
      </dl>
      {single ? (
        <Callout tone="warn" title="What local mode means">
          The AI agents on this machine run as the same account as the broker. The password stops an agent from using this portal, <code>piratebrig-admin</code> or the administrative channel, so it cannot change the setup or approve its own changes through them. It does not hide the broker's files from that account: a program running as you could read them, and could decrypt the stored credentials. Direct edits are detected by the seal above, not prevented. For that, install the broker on a server, where the agents have no account at all.
        </Callout>
      ) : (
        <Callout tone="info">The broker runs under its own account. AI clients reach it only through the agent channel or the gateway, and an agent identity can never approve a plan.</Callout>
      )}
    </Card>
  );
}

function BrokerSettings() {
  const act = useAction();
  const [data, setData] = useState<SettingsData | null>(null);
  const [edits, setEdits] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  useUnsavedChanges(Object.keys(edits).length > 0);
  const load = useCallback(async () => { const r = await get<SettingsData>("/settings"); if (r.ok) { setData(r.data); setEdits({}); setError(null); } else setError(r.error.message); }, []);
  useEffect(() => { void load(); }, [load]);
  if (!data) return <Card title="Broker settings">{error ? <Callout tone="danger">{error}<button className="btn secondary" onClick={load}>Try again</button></Callout> : <p role="status" className="muted">Loading…</p>}</Card>;

  const value = (k: string) => edits[k] ?? String(data.values[k]);
  const bad = (k: string) => { const n = Number(value(k)); return !Number.isInteger(n) || n < data.limits[k].min || n > data.limits[k].max; };
  const changed = Object.keys(edits).filter(k => edits[k] !== String(data.values[k]));

  return (
    <Card title="Broker settings">
      {data.restartRequired && <Callout tone="warn">Saved settings take effect the next time the broker starts.</Callout>}
      <div className="grid">
        {Object.keys(SETTING_LABELS).filter(k => k in data.values).map(k => (
          <Field key={k} label={SETTING_LABELS[k]} hint={`${data.limits[k].min} to ${data.limits[k].max}`} error={k in edits && bad(k) ? "Outside the allowed range." : null}>
            <input aria-label={SETTING_LABELS[k]} inputMode="numeric" value={value(k)} onChange={e => setEdits({ ...edits, [k]: e.target.value })} />
          </Field>
        ))}
      </div>
      <Check checked={value("enableFixtureProvider") === "1"} onChange={v => setEdits({ ...edits, enableFixtureProvider: v ? "1" : "0" })}>Enable the demo connection type (synthetic, never touches the network)</Check>
      <div className="row"><button className="btn secondary" disabled={act.busy} onClick={() => setEdits({})}>Discard changes</button><button className="btn primary" disabled={act.busy || changed.length === 0 || changed.some(bad)} onClick={() => act.run("Save settings", () => post("/settings", { values: Object.fromEntries(changed.map(k => [k, Number(edits[k])])) }), load)}>Save settings</button></div>
    </Card>
  );
}

function StartupFile({ state, refresh }: { state: BootstrapState; refresh: () => Promise<void> }) {
  const act = useAction();
  const current = state.startup;
  const [form, setForm] = useState({ dataDirectory: current?.dataDirectory ?? "", agentPipeName: current?.agentPipeName ?? "", adminPipeName: current?.adminPipeName ?? "" });
  if (!current) return null;
  const body = { localMode: current.localMode, fixtureProvider: current.fixtureProvider, dataDirectory: form.dataDirectory || null, agentPipeName: form.agentPipeName || null, adminPipeName: form.adminPipeName || null };

  async function saveAndRestart() {
    const saved = await act.run("Save startup file", () => post("/bootstrap/config", body));
    if (!saved.ok || !state.brokerStartedHere) { await refresh(); return; }
    await post("/bootstrap/broker/stop");
    await post("/bootstrap/broker/start");
    await new Promise(r => setTimeout(r, 1500));
    // The restart ended every session, so the login page comes next.
    await refresh();
  }

  return (
    <Card title="Startup file">
      <p className="muted small">Read once when the broker starts. Changing the data folder points the broker at a different store: connections, access rules, credentials and the password stay in the old one.</p>
      <div className="grid">
        <Field label="Data folder"><input aria-label="Data folder" value={form.dataDirectory} onChange={e => setForm({ ...form, dataDirectory: e.target.value })} /></Field>
        <Field label="AI channel name"><input aria-label="AI channel name" value={form.agentPipeName} onChange={e => setForm({ ...form, agentPipeName: e.target.value })} /></Field>
        <Field label="Administrator channel name"><input aria-label="Administrator channel name" value={form.adminPipeName} onChange={e => setForm({ ...form, adminPipeName: e.target.value })} /></Field>
      </div>
      <div className="row"><button className="btn secondary" disabled={act.busy} onClick={saveAndRestart}>{state.brokerStartedHere ? "Save and restart broker" : "Save startup file"}</button></div>
      {!state.brokerStartedHere && <p className="muted small">This portal did not start the broker, so restart it yourself for the change to take effect.</p>}
    </Card>
  );
}

export function ChangePassword({ refresh }: { refresh: () => Promise<void> }) {
  const [current, setCurrent] = useState("");
  const [first, setFirst] = useState("");
  const [second, setSecond] = useState("");
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const ready = current.length > 0 && first.length >= PASSWORD_MIN && first === second;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!ready) return;
    const body = { currentPassword: current, newPassword: first };
    setCurrent(""); setFirst(""); setSecond(""); setBusy(true);
    const r = await post("/auth/password", body);
    setBusy(false);
    setMessage(r.ok ? { ok: true, text: "Password changed. Every session was ended; log in with the new password." } : { ok: false, text: r.error.message });
    if (r.ok) await refresh();
  }

  return (
    <form className="card" onSubmit={submit}>
      <header className="card-head"><h2>Administrator password</h2></header>
      <div className="grid">
        <PasswordInput label="Current password" value={current} onChange={setCurrent} />
        <PasswordInput label="New password" fresh value={first} onChange={setFirst} hint={`${PASSWORD_MIN} characters or more`} />
        <PasswordInput label="Repeat the new password" fresh value={second} onChange={setSecond} />
      </div>
      {message && <p className={message.ok ? "ok-text" : "error"} role="status">{message.text}</p>}
      <div className="row"><button type="submit" className="btn secondary" disabled={busy || !ready}>Change password</button></div>
    </form>
  );
}
