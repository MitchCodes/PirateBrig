// Approvals and operations, maintenance windows, scheduled checks and the audit view.
import { useEffect, useState } from "react";
import { del, get, post, loadInventory, when, actor, isAdminRead, remaining, riskLabel, MAX_OPEN_WORDS, OPEN_WORD_RULES, type WordChoice, type ApprovalDetail, type ApprovalRow, type AuditEvent, type BrokerStatus, type Connection, type Operation, type Plan, type PlanDetail } from "../api";
import { Badge, Callout, Card, Confirm, Empty, Field, Icon, PageHeader, useAction, useLoad, type Tone } from "../ui";

const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const EMPTY_WINDOW = { id: "", resourceSelector: "*", timezone: "UTC", days: DAYS, start: "02:00", end: "04:00" };

const planTone = (s: string): Tone => (s === "awaiting_approval" ? "warn" : s === "approved" || s === "consumed" ? "ok" : "muted");
const opTone = (s: string): Tone => (s === "succeeded" ? "ok" : s === "needs_attention" || s === "failed" || s === "rollback_failed" ? "bad" : s === "queued" || s === "running" || s === "verifying" ? "info" : "muted");

/** The emergency stop, as reported in the broker status. */
function stopEngaged(status: BrokerStatus | null) {
  return !!status?.extensions?.some(e => e?.emergencyStop === true || e?.emergencyStopEngaged === true);
}

/** Requests an agent made for something it is not allowed to do outright. Nothing runs until a person decides here. */
function AgentRequests({ engaged, onChanged, refreshKey }: { engaged: boolean; onChanged: () => Promise<void>; refreshKey?: number }) {
  const act = useAction();
  const list = useLoad<ApprovalRow[]>("/approvals?state=pending", d => d.approvals ?? [], []);
  const [open, setOpen] = useState<ApprovalDetail | null>(null);
  const [hours, setHours] = useState("2");
  const [choices, setChoices] = useState<WordChoice[]>([]);
  const reload = list.reload;
  useEffect(() => { const t = setInterval(() => { void reload(); }, 10000); return () => clearInterval(t); }, [reload]);
  // The app noticed a new request: show it now instead of at the next tick.
  useEffect(() => { if (refreshKey) void reload(); }, [refreshKey]); // eslint-disable-line react-hooks/exhaustive-deps

  async function review(id: string) {
    const r = await get<ApprovalDetail>(`/approvals/${id}`);
    if (r.ok) { setOpen(r.data); setChoices(wordsOf(r.data).map(() => "exact")); }
  }
  const decide = (approve: boolean, scope: string, label: string) => open && act.run(label, () => post(`/approvals/${open.approval.id}/decide`, { approve, scope, hours: scope === "hours" ? Number(hours) : null, digest: approve ? open.approval.digest : null, ...(scope === "pattern" ? { pattern: choices } : {}) }), async () => { setOpen(null); await reload(); await onChanged(); });

  const words = open ? wordsOf(open) : [];
  const openCount = choices.filter(c => c !== "exact").length;

  return (
    <>
      <Card title={`Requests from agents (${list.data.length})`}>
        {list.data.length === 0 ? <Empty icon="check" title="No agent is waiting"><p>When an agent wants something it is not allowed to do outright, the request appears here and the agent waits.</p></Empty> : (
          <table>
            <thead><tr><th>Agent</th><th>Connection</th><th>Wants to</th><th>Risk</th><th>Expires</th><th></th></tr></thead>
            <tbody>{list.data.map(r => (
              <tr key={r.id}>
                <td><code>{r.principalId}</code></td><td>{r.connectionId}</td><td className="wrap">{r.summary}</td>
                <td><Badge tone={r.risk >= 2 ? "bad" : r.risk === 1 ? "warn" : "info"}>{riskLabel(r.risk)}</Badge></td><td>{remaining(r.expiresAt)}</td>
                <td><button className="btn primary small" onClick={() => review(r.id)}>Review</button></td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Card>
      {open && (
        <Card title={`Review request ${open.approval.id}`} actions={<button className="btn ghost small" onClick={() => setOpen(null)}>Close</button>}>
          <dl className="facts">
            <div><dt>Agent</dt><dd><code>{open.approval.principalId}</code></dd></div>
            <div><dt>Connection</dt><dd><code>{open.approval.connectionId}</code></dd></div>
            <div><dt>Wants to</dt><dd>{open.approval.summary}</dd></div>
            <div><dt>Its reason</dt><dd>{open.approval.reason}</dd></div>
            <div><dt>Risk</dt><dd>{riskLabel(open.approval.risk)}</dd></div>
          </dl>
          <p>The exact arguments the agent sent, which is what will run if you approve:</p>
          <pre>{JSON.stringify(open.arguments, null, 2)}</pre>
          {open.digestRequired && <Callout tone="warn" title="This request can change or destroy things">Read the arguments above before you approve. Your approval is tied to this exact request (<code>{open.approval.digest.slice(0, 19)}…</code>): if it changed in the meantime, nothing is approved.</Callout>}
          {open.review && <Callout tone="info" title="Set to Review">This connection's settings say a person decides every request of this kind. Your approval covers this one request, exactly as shown, and nothing can be remembered or allowed for a while.</Callout>}
          {engaged && <Callout tone="danger">The emergency stop is engaged, so nothing can be approved.</Callout>}
          <div className="row wrap">
            <button className="btn primary" disabled={act.busy || engaged} onClick={() => decide(true, "once", "Approve")}>Approve once</button>
            {open.remember && !open.review && <button className="btn secondary" disabled={act.busy || engaged} onClick={() => decide(true, "remember", "Approve and remember")}>Always allow exactly this</button>}
            {!open.review && <span className="inline-field"><button className="btn secondary" disabled={act.busy || engaged || !(Number(hours) >= 1 && Number(hours) <= 72)} onClick={() => decide(true, "hours", "Approve for hours")}>Allow this agent anything on this connection for</button><input aria-label="Hours" inputMode="numeric" value={hours} onChange={e => setHours(e.target.value)} /> h</span>}
            <button className="btn secondary" disabled={act.busy} onClick={() => decide(false, "deny", "Deny")}>Deny</button>
          </div>
          {open.pattern && !open.review && words.length > 1 && (
            <div className="pattern-editor">
              <h3>Or allow a pattern, so the next one needs no approval</h3>
              <p className="muted small">For a command like this one where only some words change (a service name, a number of lines). Choose which words may change. Every word keeps its place and there is no way to add words after the last one: <strong>only the words you open can differ, and each is one plain word</strong> (no spaces, quotes, slashes or leading dash). The command is allowed for every agent with permission on this connection. Blocked rules still win.</p>
              <table className="words">
                <tbody>{words.map((w, i) => (
                  <tr key={i}>
                    <td><code>{w}</code></td>
                    <td>
                      <select aria-label={`Word ${i + 1}: ${w}`} value={choices[i] ?? "exact"} disabled={i === 0 || act.busy} onChange={e => setChoices(choices.map((c, j) => (j === i ? e.target.value as WordChoice : c)))}>
                        <option value="exact">exactly this</option>
                        {(Object.keys(OPEN_WORD_RULES) as Exclude<WordChoice, "exact">[]).map(k => <option key={k} value={k} disabled={!OPEN_WORD_RULES[k].test.test(w)}>{OPEN_WORD_RULES[k].label}</option>)}
                      </select>
                    </td>
                  </tr>
                ))}</tbody>
              </table>
              <p>Allows: <code aria-label="Pattern preview">{words.map((w, i) => (choices[i] && choices[i] !== "exact" ? `<${OPEN_WORD_RULES[choices[i] as Exclude<WordChoice, "exact">].label}>` : w)).join(" ")}</code></p>
              {openCount > MAX_OPEN_WORDS && <p className="muted small">At most {MAX_OPEN_WORDS} words can be open.</p>}
              <div className="row"><button className="btn secondary" disabled={act.busy || engaged || openCount === 0 || openCount > MAX_OPEN_WORDS} onClick={() => decide(true, "pattern", "Approve and allow the pattern")}>Always allow this pattern</button></div>
            </div>
          )}
          <p className="muted small">Approving covers this one request, exactly as shown. Blocked rules still apply afterwards, and a change to the connection cancels the request.</p>
        </Card>
      )}
    </>
  );
}

/** The words of the command an agent asked to run, when it is a list of words (not raw shell text). */
function wordsOf(detail: ApprovalDetail): string[] {
  const argv = (detail.arguments as { argv?: unknown } | null)?.argv;
  return Array.isArray(argv) && argv.every(w => typeof w === "string") ? (argv as string[]) : [];
}

export function ApprovalsPage({ status, refresh, reviewTick }: { status: BrokerStatus | null; refresh: () => Promise<void>; reviewTick?: number }) {
  const act = useAction();
  const plans = useLoad<Plan[]>("/plans", d => d.plans ?? [], []);
  const operations = useLoad<Operation[]>("/operations", d => d.operations ?? [], []);
  const windows = useLoad<{ id: string; resourceSelector: string; timeZone: string; days: string[]; startMinute: number; endMinute: number }[]>("/windows", d => d.windows ?? [], []);
  const [selected, setSelected] = useState<PlanDetail | null>(null);
  const [win, setWin] = useState(EMPTY_WINDOW);
  const [reconciling, setReconciling] = useState<Operation | null>(null);
  const [stopping, setStopping] = useState(false);
  const reload = async () => { await plans.reload(); await operations.reload(); await windows.reload(); await refresh(); };
  useEffect(() => { if (reviewTick) void plans.reload(); }, [reviewTick]); // eslint-disable-line react-hooks/exhaustive-deps
  const clock = (m: number) => `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
  const toggleDay = (d: string) => setWin({ ...win, days: win.days.includes(d) ? win.days.filter(x => x !== d) : DAYS.filter(x => x === d || win.days.includes(x)) });
  const waiting = plans.data.filter(p => p.state === "awaiting_approval");
  const engaged = stopEngaged(status);
  const single = status?.isolation === "single-account";

  return (
    <>
      <PageHeader title="Approvals" lead="The AI cannot change anything by itself. It writes a plan; nothing runs until you approve that exact plan here."
        actions={<><a className="btn secondary" href="#/approvals/channels">Slack and Discord</a><button className={"btn " + (engaged ? "primary" : "danger")} onClick={() => setStopping(true)}><Icon name="stop" size={16} /> {engaged ? "Resume changes" : "Emergency stop"}</button></>} />
      {engaged && <Callout tone="danger" title="Emergency stop is engaged">No plan can be approved or started, and approvals that were waiting have been withdrawn. Reading still works.</Callout>}
      {single && <Callout tone="info">Local mode: the AI agents run as the same account as this broker. Your password and this approval step are what stand between an agent and a change, so read each plan before approving it.</Callout>}

      <AgentRequests engaged={engaged} onChanged={refresh} refreshKey={reviewTick} />

      <Card title={`Linux host plans waiting for you (${waiting.length})`}>
        {waiting.length === 0 ? <Empty icon="check" title="Nothing is waiting"><p>When the AI asks to change something, the plan appears here.</p></Empty> : (
          <table>
            <thead><tr><th>Plan</th><th>Action</th><th>Connection</th><th>Asked by</th><th>Expires</th><th></th></tr></thead>
            <tbody>{waiting.map(p => (
              <tr key={p.id}><td><code>{p.id}</code></td><td>{p.action}</td><td>{p.resourceId}</td><td>{p.requester}</td><td>{when(p.expiresAt)}</td>
                <td><button className="btn primary small" onClick={async () => { const r = await get(`/plans/${p.id}`); if (r.ok) setSelected(r.data); }}>Review</button></td></tr>
            ))}</tbody>
          </table>
        )}
      </Card>

      {selected && (
        <Card title={`Review plan ${selected.planId}`} actions={<button className="btn ghost small" onClick={() => setSelected(null)}>Close</button>}>
          <p>This is the exact document that will be carried out. Digest: <code>{selected.digest}</code></p>
          <pre>{JSON.stringify(JSON.parse(selected.canonical), null, 2)}</pre>
          {selected.state === "awaiting_approval" ? (
            <>
              <div className="row">
                <button className="btn primary" disabled={act.busy || engaged} onClick={() => act.run("Approve", () => post(`/plans/${selected.planId}/approve`, { digest: selected.digest }), async () => { setSelected(null); await reload(); })}>Approve once</button>
                <button className="btn secondary" disabled={act.busy} onClick={() => act.run("Reject", () => post(`/plans/${selected.planId}/reject`), async () => { setSelected(null); await reload(); })}>Reject</button>
              </div>
            </>
          ) : <p>This plan is {selected.state} and can no longer be decided.</p>}
        </Card>
      )}

      <Card title="Operations" actions={<button className="btn ghost small" onClick={reload}><Icon name="refresh" size={14} /> Refresh</button>}>
        {operations.data.length === 0 ? <p className="muted">No change has been carried out yet.</p> : (
          <table>
            <thead><tr><th>Operation</th><th>Plan</th><th>State</th><th>Check afterwards</th><th>Accepted</th><th></th></tr></thead>
            <tbody>{operations.data.map(o => (
              <tr key={o.id}><td><code>{o.id}</code></td><td>{o.planId}</td><td><Badge tone={opTone(o.state)}>{o.state.replace(/_/g, " ")}</Badge></td><td>{o.verificationStatus}</td><td>{when(o.acceptedAt)}</td>
                <td>{o.state === "needs_attention" && <button className="btn secondary small" onClick={() => setReconciling(o)}>Settle</button>}</td></tr>
            ))}</tbody>
          </table>
        )}
      </Card>

      <Card title="All plans">
        <table>
          <thead><tr><th>Plan</th><th>Action</th><th>Connection</th><th>State</th><th></th></tr></thead>
          <tbody>{plans.data.map(p => (
            <tr key={p.id}><td><code>{p.id}</code></td><td>{p.action}</td><td>{p.resourceId}</td><td><Badge tone={planTone(p.state)}>{p.state.replace(/_/g, " ")}</Badge></td>
              <td><button className="btn ghost small" onClick={async () => { const r = await get(`/plans/${p.id}`); if (r.ok) setSelected(r.data); }}>View</button></td></tr>
          ))}{plans.data.length === 0 && <tr><td colSpan={5} className="muted">No plans.</td></tr>}</tbody>
        </table>
      </Card>

      <Card title="Maintenance windows">
        <p className="muted small">A change can only be planned and run inside a window. With no window, every plan is refused.</p>
        <table>
          <thead><tr><th>Id</th><th>Connections</th><th>Days</th><th>Hours</th><th></th></tr></thead>
          <tbody>{windows.data.map(w => (
            <tr key={w.id}><td><code>{w.id}</code></td><td>{w.resourceSelector}</td><td>{(w.days ?? []).join(", ")}</td><td>{clock(w.startMinute ?? 0)}–{clock(w.endMinute ?? 0)} {w.timeZone}</td>
              <td><button className="btn ghost small" onClick={() => act.run("Remove window", () => del(`/windows/${w.id}`), reload)}>Remove</button></td></tr>
          ))}{windows.data.length === 0 && <tr><td colSpan={5} className="muted">No windows.</td></tr>}</tbody>
        </table>
        <div className="grid">
          <Field label="Window id"><input aria-label="Window id" value={win.id} onChange={e => setWin({ ...win, id: e.target.value })} /></Field>
          <Field label="Connections" hint="* for all, or id:<connection>"><input aria-label="Connections" value={win.resourceSelector} onChange={e => setWin({ ...win, resourceSelector: e.target.value })} /></Field>
          <Field label="Time zone" hint="IANA name, e.g. America/Chicago"><input aria-label="Time zone" value={win.timezone} onChange={e => setWin({ ...win, timezone: e.target.value })} /></Field>
          <Field label="From" hint="HH:MM"><input aria-label="From" value={win.start} onChange={e => setWin({ ...win, start: e.target.value })} /></Field>
          <Field label="Until" hint="HH:MM, up to 24:00"><input aria-label="Until" value={win.end} onChange={e => setWin({ ...win, end: e.target.value })} /></Field>
        </div>
        <div className="row wrap">{DAYS.map(d => <label key={d} className="check inline"><input type="checkbox" checked={win.days.includes(d)} onChange={() => toggleDay(d)} /> <span>{d}</span></label>)}</div>
        <button className="btn secondary" disabled={act.busy || !win.id || win.days.length === 0} onClick={() => act.run("Add window", () => post("/windows", win), async () => { setWin(EMPTY_WINDOW); await reload(); })}>Add window</button>
      </Card>

      {reconciling && (
        <div className="overlay" onMouseDown={e => { if (e.target === e.currentTarget) setReconciling(null); }}>
          <div className="dialog" role="dialog" aria-modal="true" aria-label="Settle operation">
            <h2>Settle {reconciling.id}</h2>
            <div className="dialog-body">
              <p>The broker sent this change but could not confirm what happened, so it stopped instead of sending it again. Look at the host, then record what you found. Nothing is re-sent either way.</p>
            </div>
            <div className="dialog-actions">
              <button className="btn secondary" onClick={() => setReconciling(null)}>Cancel</button>
              <button className="btn secondary" disabled={act.busy} onClick={() => act.run("Record as failed", () => post(`/operations/${reconciling.id}/reconcile`, { outcome: "failed" }), reload).then(() => setReconciling(null))}>It did not happen</button>
              <button className="btn primary" disabled={act.busy} onClick={() => act.run("Record as succeeded", () => post(`/operations/${reconciling.id}/reconcile`, { outcome: "succeeded" }), reload).then(() => setReconciling(null))}>It did happen</button>
            </div>
          </div>
        </div>
      )}
      {stopping && (
        <Confirm title={engaged ? "Resume changes?" : "Engage the emergency stop?"} confirmLabel={engaged ? "Resume" : "Stop everything"} danger={!engaged} busy={act.busy} onCancel={() => setStopping(false)}
          onConfirm={() => act.run(engaged ? "Resume" : "Emergency stop", () => post("/emergency-stop", { engaged: !engaged }), reload).then(() => setStopping(false))}>
          {engaged ? <p>Plans can be approved and started again. Approvals withdrawn by the stop stay withdrawn.</p> : <p>No change can be approved or started until you resume, and approvals that are waiting are withdrawn. A change already being carried out is not interrupted.</p>}
        </Confirm>
      )}
    </>
  );
}

// ---------- schedules ----------

export function SchedulesPage() {
  const act = useAction();
  const schedules = useLoad<{ id: string; resourceId: string; intervalMinutes: number; lastRunAt?: string; lastOutcome?: string }[]>("/schedules", d => d.schedules ?? [], []);
  const findings = useLoad<{ id: number; resourceId: string; severity: string; summary: string; state: string; lastSeen: string }[]>("/reports", d => d.findings ?? [], []);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [form, setForm] = useState({ id: "", resourceId: "", intervalMinutes: "60" });
  useEffect(() => { void loadInventory().then(r => { if (r.ok) setConnections(r.data.resources); }); }, []);
  const reload = async () => { await schedules.reload(); await findings.reload(); };

  return (
    <>
      <PageHeader title="Scheduled checks" lead="The broker looks at a connection on a schedule and records what it finds, whether or not an AI session is open. Scheduled checks only read." />
      <Card title="Schedules">
        {schedules.data.length === 0 ? <p className="muted">No scheduled checks.</p> : (
          <table>
            <thead><tr><th>Id</th><th>Connection</th><th>Every</th><th>Last run (UTC)</th><th>Result</th><th></th></tr></thead>
            <tbody>{schedules.data.map(s => (
              <tr key={s.id}><td><code>{s.id}</code></td><td>{s.resourceId}</td><td>{s.intervalMinutes} min</td><td>{when(s.lastRunAt) || "not yet"}</td><td>{s.lastOutcome ?? ""}</td>
                <td><button className="btn ghost small" onClick={() => act.run("Remove schedule", () => del(`/schedules/${s.id}`), reload)}>Remove</button></td></tr>
            ))}</tbody>
          </table>
        )}
        <div className="grid">
          <Field label="Schedule id"><input aria-label="Schedule id" value={form.id} onChange={e => setForm({ ...form, id: e.target.value })} /></Field>
          <Field label="Connection"><select aria-label="Connection" value={form.resourceId} onChange={e => setForm({ ...form, resourceId: e.target.value })}><option value="">Choose…</option>{connections.map(r => <option key={r.id}>{r.id}</option>)}</select></Field>
          <Field label="Every (minutes)"><input aria-label="Every (minutes)" inputMode="numeric" value={form.intervalMinutes} onChange={e => setForm({ ...form, intervalMinutes: e.target.value })} /></Field>
        </div>
        <button className="btn secondary" disabled={act.busy || !form.id || !form.resourceId || !(Number(form.intervalMinutes) > 0)} onClick={() => act.run("Add schedule", () => post("/schedules", { id: form.id, resourceId: form.resourceId, intervalMinutes: Number(form.intervalMinutes) }), async () => { setForm({ id: "", resourceId: "", intervalMinutes: "60" }); await reload(); })}>Add schedule</button>
      </Card>
      <Card title="Findings">
        {findings.data.length === 0 ? <p className="muted">Nothing found.</p> : (
          <table>
            <thead><tr><th>Last seen (UTC)</th><th>Connection</th><th>Severity</th><th>Finding</th><th>State</th></tr></thead>
            <tbody>{findings.data.map(f => <tr key={f.id}><td>{when(f.lastSeen)}</td><td>{f.resourceId}</td><td>{f.severity}</td><td>{f.summary}</td><td><Badge tone={f.state === "open" ? "warn" : "muted"}>{f.state}</Badge></td></tr>)}</tbody>
          </table>
        )}
      </Card>
    </>
  );
}

// ---------- audit ----------

export function AuditPage() {
  const list = useLoad<AuditEvent[]>("/audit", d => d.events ?? [], []);
  const [text, setText] = useState("");
  const [channel, setChannel] = useState("all");
  const [refusedOnly, setRefusedOnly] = useState(false);
  const [showReads, setShowReads] = useState(false);
  const shown = [...list.data].reverse().filter(e => (showReads || !isAdminRead(e)) &&
    (channel === "all" || e.record.channel === channel) && (!refusedOnly || e.record.authorization === "denied") &&
    (!text || [e.record.tool, e.record.resourceId, e.record.principalId, e.record.outcome].join(" ").toLowerCase().includes(text.toLowerCase())));

  return (
    <>
      <PageHeader title="Audit" lead="What the AI and the administrator did in the last 24 hours. The broker writes this record itself; a read that cannot be recorded is not answered."
        actions={<button className="btn secondary" onClick={list.reload}><Icon name="refresh" size={16} /> Refresh</button>} />
      {list.error && <Callout tone="danger">{list.error}</Callout>}
      <div className="row wrap filters">
        <input className="search" aria-label="Filter" placeholder="Filter by action, connection or identity" value={text} onChange={e => setText(e.target.value)} />
        <select aria-label="Channel" value={channel} onChange={e => setChannel(e.target.value)}><option value="all">Everyone</option><option value="agent">AI agents</option><option value="admin">Administrator</option><option value="gateway">Refused at the gateway</option></select>
        <label className="check inline"><input type="checkbox" checked={refusedOnly} onChange={e => setRefusedOnly(e.target.checked)} /> <span>Refused only</span></label>
        <label className="check inline"><input type="checkbox" checked={showReads} onChange={e => setShowReads(e.target.checked)} /> <span>Include the administrator viewing pages</span></label>
      </div>
      <Card>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Who</th><th>Action</th><th>Connection</th><th>Allowed</th><th>Result</th></tr></thead>
          <tbody>{shown.slice(0, 300).map(e => (
            <tr key={e.seq}><td>{when(e.timestamp)}</td><td>{actor(e)}</td><td><code>{e.record.tool}</code></td><td>{e.record.resourceId ?? ""}</td>
              <td><Badge tone={e.record.authorization === "denied" ? "bad" : "ok"}>{e.record.authorization}</Badge></td><td>{e.record.outcome}{e.record.errorCode ? ` (${e.record.errorCode})` : ""}</td></tr>
          ))}{shown.length === 0 && <tr><td colSpan={6} className="muted">No matching records.</td></tr>}</tbody>
        </table>
      </Card>
    </>
  );
}
