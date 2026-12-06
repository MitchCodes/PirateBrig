import { useCallback, useEffect, useState, type ReactNode } from "react";
import { get, post, readOAuthReturn, setSessionEndedHandler, type AuthState, type BootstrapState, type BrokerStatus } from "./api";
import { Badge, Icon, ToastHost, useRoute } from "./ui";
import { FirstRun, LoginPage, SetPasswordPage, StartPage, TamperBanner, TamperPanel } from "./pages/auth";
import { OverviewPage } from "./pages/overview";
import { ConnectionPage, ConnectionsPage, NewConnectionPage } from "./pages/connections";
import { GatewayConnectionPage, GatewayConnectionsPage, NewGatewayConnectionPage, OAuthCallbackPage } from "./pages/gateway";
import { AccessPage, ClientsPage, CredentialsPage } from "./pages/admin";
import { ApprovalsPage, AuditPage, SchedulesPage } from "./pages/operations";
import { ChatChannelsPage } from "./pages/chat";
import { ConnectAgentPage } from "./pages/connectAgent";
import { SettingsPage } from "./pages/settings";
import { useReviewWatcher } from "./reviews";

export { CredentialsPage } from "./pages/admin";
export { ApprovalsPage } from "./pages/operations";
export { ChatChannelsPage } from "./pages/chat";
export { ChangePassword } from "./pages/settings";
export { NewConnectionPage } from "./pages/connections";
export { ClientsPage } from "./pages/admin";
export { GatewayConnectionPage, GatewayConnectionsPage, NewGatewayConnectionPage } from "./pages/gateway";

const NAV: { path: string; label: string; icon: string }[] = [
  { path: "overview", label: "Overview", icon: "home" },
  { path: "connections", label: "Connections", icon: "plug" },
  { path: "clients", label: "AI clients", icon: "bot" },
  { path: "hosts", label: "Linux hosts", icon: "server" },
  { path: "credentials", label: "Host credentials", icon: "key" },
  { path: "access", label: "Host access", icon: "users" },
  { path: "approvals", label: "Approvals", icon: "check" },
  { path: "schedules", label: "Scheduled checks", icon: "clock" },
  { path: "audit", label: "Audit", icon: "list" },
  { path: "settings", label: "Settings", icon: "gear" },
];

export function App() {
  return <ToastHost><Shell /></ToastHost>;
}

function Shell() {
  const [route, go] = useRoute();
  const [state, setState] = useState<BootstrapState | null>(null);
  const [auth, setAuth] = useState<AuthState | null>(null);
  const [status, setStatus] = useState<BrokerStatus | null>(null);
  const [ended, setEnded] = useState(false);
  const [reviewing, setReviewing] = useState(false);
  const [menu, setMenu] = useState(false);
  // Google sends the browser to /oauth/callback with a one-time code. It is kept here, in memory, so a login in between does not lose it,
  // and removed from the address bar at once so it is not left in the history.
  const [oauth, setOauth] = useState(() => readOAuthReturn());
  useEffect(() => { if (oauth) window.history.replaceState(null, "", "/#/connections"); }, [oauth]);

  const refresh = useCallback(async () => {
    const a = await get<AuthState>("/auth/state");
    const now = a.ok ? a.data : null;
    setAuth(now);
    const s = await get<BootstrapState>("/bootstrap/state");
    setState(s.ok ? s.data : null);
    // These need a session; asking without one would only produce a refusal.
    const b = now?.authenticated ? await get<BrokerStatus>("/status") : null;
    setStatus(b?.ok ? b.data : null);
  }, []);

  useEffect(() => {
    setSessionEndedHandler(() => { setEnded(true); void refresh(); });
    void refresh();
    return () => setSessionEndedHandler(null);
  }, [refresh]);

  // Moving between pages is a natural moment to pick up a new approval request or a seal change.
  const where = route.join("/");
  useEffect(() => { if (auth?.authenticated) void refresh(); }, [where]); // eslint-disable-line react-hooks/exhaustive-deps

  // Keep the seal status current while the page is open.
  const authed = !!auth?.authenticated;
  // Requests from agents and plans waiting for approval: checked every few seconds, announced with a notice when a new one arrives.
  const reviews = useReviewWatcher(authed, () => go("approvals"));
  const waiting = reviews.count;
  useEffect(() => {
    if (!authed) return;
    const timer = setInterval(() => { void refresh(); }, 30000);
    return () => clearInterval(timer);
  }, [authed, refresh]);

  if (!state || !auth) return <div className="center"><p className="muted">Loading…</p></div>;

  const modified = authed && auth.sealStatus === "modified";
  const single = status?.isolation === "single-account";
  const page = route[0] ?? "overview";

  async function logout() {
    await post("/auth/logout");
    setEnded(false); setReviewing(false);
    await refresh();
  }

  if (!authed) {
    let body: ReactNode;
    if (auth.brokerReachable && !auth.initialized) body = <SetPasswordPage onDone={refresh} />;
    else if (auth.brokerReachable) body = <LoginPage ended={ended} retryAfterSeconds={auth.retryAfterSeconds} onDone={async () => { setEnded(false); await refresh(); }} />;
    else if (state.configured || state.mode === "server" || state.mode === "container") body = <StartPage state={state} onDone={refresh} />;
    else body = <FirstRun state={state} onDone={refresh} />;
    return (
      <div className="gate">
        <div className="brand large"><span className="logo"><Icon name="shield" size={22} /></span> PirateBrig</div>
        {body}
        <p className="muted small gate-foot">{auth.brokerReachable ? "Broker running" : "Broker not reachable"} · this portal answers on this machine only</p>
      </div>
    );
  }

  if (modified && !reviewing) {
    return (
      <div className="gate">
        <div className="brand large"><span className="logo"><Icon name="shield" size={22} /></span> PirateBrig</div>
        <TamperPanel groups={auth.modifiedGroups ?? []} onReview={() => setReviewing(true)} onAccepted={refresh} />
        <p className="gate-foot"><button className="link" onClick={logout}>Log out</button></p>
      </div>
    );
  }

  let content: ReactNode;
  if (oauth) content = <OAuthCallbackPage params={oauth} go={go} done={() => setOauth(null)} />;
  else if (page === "connections" && route[1] === "new") content = <NewGatewayConnectionPage go={go} />;
  else if (page === "connections" && route[1]) content = <GatewayConnectionPage key={route[1]} id={decodeURIComponent(route[1])} go={go} startTab={route[2] === "host-setup" ? "Host setup" : undefined} />;
  else if (page === "connections") content = <GatewayConnectionsPage go={go} />;
  else if (page === "hosts" && route[1] === "new") content = <NewConnectionPage go={go} status={status} />;
  else if (page === "hosts" && route[1]) content = <ConnectionPage key={route[1]} id={decodeURIComponent(route[1])} go={go} />;
  else if (page === "hosts") content = <ConnectionsPage go={go} />;
  else if (page === "credentials") content = <CredentialsPage />;
  else if (page === "access") content = <AccessPage go={go} status={status} />;
  else if (page === "clients" && route[1] === "connect") content = <ConnectAgentPage state={state} status={status} go={go} />;
  else if (page === "clients") content = <ClientsPage state={state} status={status} go={go} />;
  else if (page === "approvals" && route[1] === "channels") content = <ChatChannelsPage />;
  else if (page === "approvals") content = <ApprovalsPage status={status} refresh={refresh} reviewTick={reviews.tick} />;
  else if (page === "schedules") content = <SchedulesPage />;
  else if (page === "audit") content = <AuditPage />;
  else if (page === "settings") content = <SettingsPage state={state} status={status} auth={auth} refresh={refresh} />;
  else content = <OverviewPage go={go} status={status} reviewTick={reviews.tick} />;

  return (
    <div className={"app" + (menu ? " menu-open" : "")}>
      <aside className="sidebar">
        <div className="brand"><span className="logo"><Icon name="shield" size={18} /></span> PirateBrig</div>
        <nav aria-label="Main">
          {NAV.map(n => (
            <button key={n.path} className={"nav-item" + (page === n.path ? " active" : "")} aria-current={page === n.path ? "page" : undefined} onClick={() => { go(n.path); setMenu(false); void refresh(); }}>
              <Icon name={n.icon} /> <span>{n.label}</span>
              {n.path === "approvals" && waiting > 0 && <span className="count" aria-label={`${waiting} waiting`}>{waiting}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <Badge tone={auth.brokerReachable ? "ok" : "bad"}>{auth.brokerReachable ? "Broker running" : "Broker not reachable"}</Badge>
          {status && <Badge tone={single ? "warn" : "ok"}>{single ? "Local mode" : "Separated"}</Badge>}
          <button className="btn ghost small" onClick={logout}><Icon name="logout" size={15} /> Log out</button>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <button className="btn ghost" aria-label="Menu" onClick={() => setMenu(!menu)}><Icon name="menu" /></button>
          <div className="brand"><span className="logo"><Icon name="shield" size={18} /></span> PirateBrig</div>
        </header>
        {modified && <TamperBanner groups={auth.modifiedGroups ?? []} onAccepted={async () => { setReviewing(false); await refresh(); }} />}
        <main>{content}</main>
      </div>
    </div>
  );
}
