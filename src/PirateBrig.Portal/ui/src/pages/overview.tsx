// The first page after login: what is set up, what needs attention, and what to do next.
import { useEffect, useState } from "react";
import { loadInventory, when, actor, isAdminRead, type ApprovalRow, type AuditEvent, type BrokerStatus, type Connection, type GatewayConnection, type GrantRow, type Plan, type Principal, type Token } from "../api";
import { Badge, Callout, Card, Icon, PageHeader, Stat, useLoad } from "../ui";

export function OverviewPage({ go, status, reviewTick }: { go: (path: string) => void; status: BrokerStatus | null; reviewTick?: number }) {
  const [hosts, setHosts] = useState<Connection[] | null>(null);
  const connections = useLoad<GatewayConnection[]>("/gateway/connections", d => d.connections ?? [], []);
  const grants = useLoad<GrantRow[]>("/grants", d => d.grants ?? [], []);
  const requests = useLoad<ApprovalRow[]>("/approvals?state=pending", d => d.approvals ?? [], []);
  const tokens = useLoad<Token[]>("/tokens", d => d.tokens ?? [], []);
  const principals = useLoad<Principal[]>("/principals", d => d.principals ?? [], []);
  const plans = useLoad<Plan[]>("/plans", d => d.plans ?? [], []);
  const audit = useLoad<AuditEvent[]>("/audit", d => d.events ?? [], []);
  // A new request arrived (or one was decided elsewhere): load the lists that show it again.
  useEffect(() => { if (reviewTick) { void requests.reload(); void plans.reload(); void audit.reload(); } }, [reviewTick]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { void loadInventory().then(r => setHosts(r.ok ? r.data.resources : [])); }, []);

  const waiting = requests.data.length + plans.data.filter(p => p.state === "awaiting_approval").length;
  const refused = audit.data.filter(e => e.record.authorization === "denied").length;
  const agents = new Set([...tokens.data.filter(t => !t.revokedAt).map(t => t.principalId)]).size;
  const active = grants.data.filter(g => g.active);
  const hasConnection = connections.data.length > 0 || (hosts?.length ?? 0) > 0;
  const hasAgent = agents > 0 || principals.data.length > 0;
  const hasAccess = active.some(g => g.mode !== "deny");
  const loaded = hosts !== null && connections.loaded;
  const steps: [boolean, string, string, string][] = [
    [hasConnection, "Add a connection", "A server, mail account, folder or database an agent may use.", "connections/new"],
    [hasAgent, "Enroll an agent", "Gives one AI client its own token. Nothing can connect without one.", "clients"],
    [hasAccess, "Give it permissions", "On the connection's Permissions tab: what it may do, and for how long.", connections.data[0] ? "connections/" + connections.data[0].id : "connections"],
    [false, "Connect your AI client", "A step-by-step guide for Claude Code, Codex, Claude Desktop, Cursor and VS Code.", "clients/connect"],
  ];
  const temporary = active.filter(g => g.expiresAt && g.mode === "allow");

  return (
    <>
      <PageHeader title="Overview" lead={status?.isolation === "single-account" ? "Running on this PC in local mode." : "Running as a separated installation."} />
      <div className="overview-priority"><Callout tone={status?.ready ? "info" : "warn"} title={status?.ready ? "Broker ready" : "Broker needs attention"}>Connections enforce their rules and agent permissions. <button className="link" onClick={() => go("settings")}>Broker settings</button></Callout><div className="actions"><button className="btn primary" onClick={() => go("connections/new")}>Add connection</button><button className="btn secondary" onClick={() => go("clients/connect")}>Connect an AI client</button>{waiting > 0 && <button className="btn secondary" onClick={() => go("approvals")}>Review {waiting} pending</button>}</div></div>
      {[connections.error, requests.error, grants.error, audit.error].filter(Boolean).map((error, i) => <Callout key={i} tone="danger">{error}</Callout>)}
      <div className="stats">
        <Stat label="Connections" value={connections.data.length + (hosts?.length ?? 0)} hint={`${connections.data.filter(c => c.enabled).length + (hosts ?? []).filter(c => c.enabled).length} switched on`} />
        <Stat label="Waiting for you" value={waiting} tone={waiting > 0 ? "warn" : undefined} hint={waiting > 0 ? "requests need your decision" : "nothing waiting"} />
        <Stat label="Agents" value={agents} hint="enrolled with a token" />
        <Stat label="Refused in recent activity" value={refused} tone={refused > 0 ? "info" : undefined} hint="requests the broker said no to" />
      </div>

      {loaded && !(hasConnection && hasAgent && hasAccess) && (
        <Card title="Finish setting up">
          <ol className="todo">
            {steps.map(([done, title, text, path]) => (
              <li key={title} className={done ? "done" : ""}>
                <span className="num">{done ? <Icon name="check" size={14} /> : ""}</span>
                <div><strong>{title}</strong><span className="muted"> {text}</span></div>
                {!done && <button className="btn secondary small" onClick={() => go(path)}>Open</button>}
              </li>
            ))}
          </ol>
        </Card>
      )}

      {waiting > 0 && (
        <Card title="Waiting for you" actions={<button className="btn primary small" onClick={() => go("approvals")}>Review</button>}>
          <p>{waiting === 1 ? "One request is" : `${waiting} requests are`} waiting. The agent is paused until you decide.</p>
        </Card>
      )}

      {connections.loaded && connections.data.some(c => !c.enabled || c.grants === 0) && <Card title="Connections to review"><p className="muted">These connections are switched off or have no agent access. Their live health has not been checked.</p><div className="attention-list">{connections.data.filter(c => !c.enabled || c.grants === 0).slice(0, 5).map(c => <a key={c.id} href={"#/connections/" + c.id}><strong>{c.name}</strong><span>{!c.enabled ? "Switched off" : "No agent access"}</span><Icon name="chevron" size={16} /></a>)}</div></Card>}
      {temporary.length > 0 && (
        <Card title="Temporary access in effect">
          <table>
            <tbody>{temporary.map(g => (
              <tr key={g.id} className="clickable" onClick={() => go("connections/" + g.connectionId)}>
                <td><code>{g.principalId}</code></td><td>{g.connectionId}</td><td>{g.allowAll ? <Badge tone="warn">unrestricted</Badge> : <Badge tone="ok">allowed</Badge>}</td><td>until {when(g.expiresAt)} UTC</td>
              </tr>
            ))}</tbody>
          </table>
        </Card>
      )}

      <Card title="Connections" actions={<button className="btn ghost small" onClick={() => go("connections")}>All connections <Icon name="chevron" size={14} /></button>}>
        {connections.data.length === 0 && (hosts?.length ?? 0) === 0 ? <p className="muted">None yet.</p> : (
          <table>
            <tbody>
              {connections.data.slice(0, 6).map(c => (
                <tr key={c.id} className="clickable" onClick={() => go("connections/" + c.id)}><td><strong>{c.name}</strong> <code>{c.id}</code></td><td>{c.type}</td><td><Badge tone={c.enabled ? "ok" : "muted"}>{c.enabled ? "On" : "Off"}</Badge></td></tr>
              ))}
              {(hosts ?? []).slice(0, 4).map(c => (
                <tr key={c.id} className="clickable" onClick={() => go("hosts/" + c.id)}><td><strong>{c.displayName}</strong> <code>{c.id}</code></td><td>Linux host (managed)</td><td><Badge tone={c.enabled ? "ok" : "muted"}>{c.enabled ? "On" : "Off"}</Badge></td></tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <Card title="Recent activity" actions={<button className="btn ghost small" onClick={() => go("audit")}>Audit <Icon name="chevron" size={14} /></button>}>
        {audit.data.length === 0 ? <p className="muted">Nothing recorded yet.</p> : (
          <table>
            <tbody>{[...audit.data].reverse().filter(e => !isAdminRead(e)).slice(0, 8).map(e => (
              <tr key={e.seq}><td>{when(e.timestamp)}</td><td>{actor(e)}</td><td><code>{e.record.tool}</code></td><td>{e.record.resourceId ?? ""}</td>
                <td><Badge tone={e.record.authorization === "denied" ? "bad" : e.record.outcome === "success" ? "ok" : "warn"}>{e.record.authorization === "denied" ? "refused" : e.record.outcome}</Badge></td></tr>
            ))}</tbody>
          </table>
        )}
      </Card>
    </>
  );
}
