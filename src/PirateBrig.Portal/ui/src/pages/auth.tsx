// Everything shown before the administrator is logged in, plus the tamper-seal warning shown after.
import { useState, type FormEvent } from "react";
import { post, PASSWORD_MIN, SEAL_GROUPS, describe, type BootstrapState } from "../api";
import { Callout, Card, Check, Icon, PasswordInput, useAction } from "../ui";

export function FirstRun({ state, onDone }: { state: BootstrapState; onDone: () => Promise<void> }) {
  const act = useAction();
  const [demo, setDemo] = useState(true);
  const installed = state.brokerInstalled && state.adapterInstalled;

  async function setUp() {
    const written = await act.run("Write configuration", () => post("/bootstrap/config", { localMode: true, fixtureProvider: demo }));
    if (!written.ok) { await onDone(); return; }
    await act.run("Start broker", () => post("/bootstrap/broker/start"));
    await new Promise(r => setTimeout(r, 1500));
    await onDone();
  }

  return (
    <div className="center">
      <Card title="Set up on this PC">
        <p>This runs the broker on this computer, under your own account, next to your AI agents. You can add your hosts, decide what the AI may see and do, and approve its changes from this portal.</p>
        <ul className="checklist">
          <li className={installed ? "done" : ""}><Icon name={installed ? "check" : "alert"} size={16} /> Programs installed in <code>{state.root}</code></li>
        </ul>
        {state.insideCheckout && <Callout tone="danger">This folder is inside a source checkout. Publish to a folder outside it; configuration cannot be written here.</Callout>}
        {!installed && <Callout tone="warn">The broker and adapter are not in this folder yet. Run <code>scripts/publish.ps1</code> from the repository first.</Callout>}
        <Check checked={demo} onChange={setDemo}>Include a demo connection type, so you can try things without a real host</Check>
        <Callout tone="info" title="Local mode">
          Your AI agents run as the same account as the broker, so the administrator password you set next is what keeps an agent from changing this setup or approving its own changes. For stronger separation, run the broker as an account of its own on a server instead, so agents cannot reach its files.
        </Callout>
        <div className="row">
          <button className="btn primary" disabled={act.busy || !installed || !!state.insideCheckout} onClick={setUp}>Set up and start</button>
        </div>
      </Card>
    </div>
  );
}

export function StartPage({ state, onDone }: { state: BootstrapState; onDone: () => Promise<void> }) {
  const act = useAction();
  const server = state.mode === "server";
  const container = state.mode === "container";
  return (
    <div className="center">
      <Card title="The broker is not running">
        {container ? (
          <>
            <p>In Docker the broker runs in this same container and starts with it. It is not running, so something went wrong while it started.</p>
            <p>Look at the container's output: <code>docker compose logs piratebrig</code>.</p>
            <button className="btn secondary" onClick={onDone}><Icon name="refresh" size={16} /> Check again</button>
          </>
        ) : server ? (
          <>
            <p>On a server the broker runs as a service. Start it there, then reload this page.</p>
            <p><code>sudo systemctl start piratebrig-broker</code> on Linux, or <code>Start-Service PirateBrigBroker</code> on Windows.</p>
            <button className="btn secondary" onClick={onDone}><Icon name="refresh" size={16} /> Check again</button>
          </>
        ) : (
          <>
            <p>Start it, then log in. Nothing can be viewed or changed while it is stopped.</p>
            <button className="btn primary" disabled={act.busy || !state.brokerInstalled} onClick={() => act.run("Start broker", () => post("/bootstrap/broker/start"), async () => { await new Promise(r => setTimeout(r, 1500)); await onDone(); })}>Start broker</button>
          </>
        )}
      </Card>
    </div>
  );
}

export function SetPasswordPage({ onDone }: { onDone: () => Promise<void> }) {
  const [first, setFirst] = useState("");
  const [second, setSecond] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const ready = first.length >= PASSWORD_MIN && first === second;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!ready) return;
    const password = first;
    // The password leaves the page state as soon as it is sent.
    setFirst(""); setSecond(""); setBusy(true);
    const set = await post("/auth/initialize", { password });
    const login = set.ok ? await post("/auth/login", { password }) : set;
    setBusy(false);
    if (!login.ok) setError(set.ok ? describe(login) : "That password was not accepted. Use 12 characters or more, not all the same.");
    await onDone();
  }

  return (
    <div className="center">
      <form className="card" onSubmit={submit}>
        <header className="card-head"><h2>Set the administrator password</h2></header>
        <p>Every change to this setup needs this password: in this portal, in <code>piratebrig-admin</code>, and on the broker's administrative channel itself. The broker stores only a salted hash of it.</p>
        <Callout tone="warn">Set it now. Until a password exists, any program running under your account could set one first. There is no reset: if you lose it, the broker's store has to be restored from a backup or started again.</Callout>
        <div className="grid">
          <PasswordInput label="New password" fresh value={first} onChange={setFirst} hint={`${PASSWORD_MIN} characters or more`} />
          <PasswordInput label="Repeat the password" fresh value={second} onChange={setSecond} />
        </div>
        {second.length > 0 && first !== second && <p className="error">The two entries do not match.</p>}
        {error && <p className="error" role="status">{error}</p>}
        <div className="row"><button type="submit" className="btn primary" disabled={busy || !ready}>Set password</button></div>
      </form>
    </div>
  );
}

export function LoginPage({ ended, retryAfterSeconds, onDone }: { ended: boolean; retryAfterSeconds: number; onDone: () => Promise<void> }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!password) return;
    const body = { password };
    setPassword(""); setBusy(true);
    const r = await post("/auth/login", body);
    setBusy(false);
    setError(r.ok ? null : r.status === 429 ? "Too many wrong passwords. Wait a little and try again." : r.status === 401 ? "The password was not accepted." : r.error.message);
    await onDone();
  }

  return (
    <div className="center narrow">
      <form className="card" onSubmit={submit}>
        <header className="card-head"><h2>Log in</h2></header>
        {ended && <Callout tone="info">Your session ended. Log in again to continue.</Callout>}
        <p>Enter the administrator password to view or change the setup.</p>
        <PasswordInput label="Administrator password" value={password} onChange={setPassword} />
        {retryAfterSeconds > 0 && <p className="error">Logins are delayed for about {retryAfterSeconds} more seconds after repeated wrong passwords.</p>}
        {error && <p className="error" role="status">{error}</p>}
        <div className="row"><button type="submit" className="btn primary" disabled={busy || !password}>Log in</button></div>
      </form>
    </div>
  );
}

const sealNames = (groups: string[]) => groups.map(g => SEAL_GROUPS[g] ?? g);

export function TamperPanel({ groups, onReview, onAccepted }: { groups: string[]; onReview: () => void; onAccepted: () => Promise<void> }) {
  const act = useAction();
  return (
    <div className="center">
      <section className="card danger" role="alert">
        <header className="card-head"><h2>The configuration was changed outside this portal</h2></header>
        <p>Since it was last sealed with your password, something other than this portal or <code>piratebrig-admin</code> changed:</p>
        <ul>{sealNames(groups).map(g => <li key={g}>{g}</li>)}</ul>
        <p>That means a program edited the broker's files directly. It may have been you. If it was not, look at what changed before you accept it. This check finds such changes; it cannot prevent them or undo them.</p>
        <div className="row">
          <button className="btn primary" onClick={onReview}>Review the configuration</button>
          <button className="btn secondary" disabled={act.busy} onClick={() => act.run("Accept", () => post("/auth/reseal"), onAccepted)}>Accept the current configuration</button>
        </div>
      </section>
    </div>
  );
}

export function TamperBanner({ groups, onAccepted }: { groups: string[]; onAccepted: () => Promise<void> }) {
  const act = useAction();
  return (
    <div className="callout danger banner" role="alert">
      <div>Changed outside this portal: {sealNames(groups).join("; ")}. Check the relevant pages, then{" "}
        <button className="btn secondary small" disabled={act.busy} onClick={() => act.run("Accept", () => post("/auth/reseal"), onAccepted)}>accept the current configuration</button>
      </div>
    </div>
  );
}
