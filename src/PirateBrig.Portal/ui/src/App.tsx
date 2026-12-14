import { ThemePicker } from "./theme";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { get, post, readOAuthReturn, setSessionEndedHandler, type AuthState, type BootstrapState, type BrokerStatus } from "./api";
import { Badge, Callout, Icon, ToastHost, useRoute } from "./ui";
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
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const [reviewing, setReviewing] = useState(false);
  const [menu, setMenu] = useState(false);
  const navigation = useRef<HTMLElement>(null);
  const [compact, setCompact] = useState(() => window.matchMedia?.("(max-width: 860px)").matches ?? false);
  useEffect(() => {
    const media = window.matchMedia?.("(max-width: 860px)");
    const update = () => { setCompact(media?.matches ?? false); setMenu(false); };
    media?.addEventListener("change", update);
    return () => media?.removeEventListener("change", update);
  }, []);
  useEffect(() => {
    if (!menu) return;
    const trigger = document.activeElement as HTMLElement | null;
    const root = navigation.current;
    const items = () => Array.from(root?.querySelectorAll<HTMLElement>('button:not(:disabled), select, a[href]') ?? []);
    items()[0]?.focus();
    const keys = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.preventDefault(); setMenu(false); }
      if (e.key === "Tab") {
        const all = items(), first = all[0], last = all.at(-1);
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last?.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first?.focus(); }
      }
    };
    root?.addEventListener("keydown", keys);
    return () => { root?.removeEventListener("keydown", keys); trigger?.focus(); };
  }, [menu]);
  // Google sends the browser to /oauth/callback with a one-time code. It is kept here, in memory, so a login in between does not lose it,
  // and removed from the address bar at once so it is not left in the history.
  const [oauth, setOauth] = useState(() => readOAuthReturn());
  useEffect(() => { if (oauth) window.history.replaceState(null, "", "/#/connections"); }, [oauth]);

  const refresh = useCallback(async () => {
    const a = await get<AuthState>("/auth/state");
    if (!a.ok) { setRefreshError(a.error.message); return; }
    const now = a.data;
    setAuth(now);
    const s = await get<BootstrapState>("/bootstrap/state");
    if (!s.ok) { setRefreshError(s.error.message); return; }
    setState(s.data);
    setRefreshError(null);
    // These need a session; asking without one would only produce a refusal.
    const b = now?.authenticated ? await get<BrokerStatus>("/status") : null;
    setStatus(b?.ok ? b.data : null);
  }, []);

  useEffect(() => {
    setSessionEndedHandler(() => { setEnded(true); setAuth(a => a ? { ...a, authenticated: false } : a); void refresh(); });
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

  if (!state || !auth) return <div className="gate"><div className="center">{refreshError ? <Callout tone="danger" title="Unable to load PirateBrig">{refreshError}<div className="row"><button className="btn secondary" onClick={refresh}>Try again</button></div></Callout> : <p className="muted" role="status">Loading PirateBrig…</p>}</div></div>;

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
        <div className="gate-theme"><ThemePicker /></div>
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
        <div className="gate-theme"><ThemePicker /></div>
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
      <a className="skip-link" href="#main-content" onClick={e => { e.preventDefault(); document.getElementById("main-content")?.focus(); }}>Skip to content</a>
      {menu && <button className="menu-backdrop" aria-label="Close navigation" onClick={() => setMenu(false)} />}
      <aside ref={navigation} className="sidebar" inert={compact && !menu} aria-label="Navigation">
        <div className="brand"><span className="logo"><Icon name="shield" size={18} /></span> PirateBrig</div>
        <nav aria-label="Main">
          {[{label: "Workspace", paths: ["overview", "connections", "clients"]}, {label: "Oversight", paths: ["approvals", "audit", "schedules"]}, {label: "Host administration", paths: ["hosts", "credentials", "access"]}, {label: "Preferences", paths: ["settings"]}].map(group => <div className="nav-group" key={group.label}><p className="nav-label">{group.label}</p>{group.paths.map(path => NAV.find(n => n.path === path)!).map(n => (
            <button key={n.path} className={"nav-item" + (page === n.path ? " active" : "")} aria-current={page === n.path ? "page" : undefined} onClick={() => { go(n.path); setMenu(false); void refresh(); }}>
              <Icon name={n.icon} /> <span>{n.label}</span>
              {n.path === "approvals" && waiting > 0 && <span className="count" aria-label={`${waiting} waiting`}>{waiting}</span>}
            </button>
          ))}</div>)}
        </nav>
        <div className="sidebar-foot">
          <ThemePicker />
          <Badge tone={auth.brokerReachable ? "ok" : "bad"}>{auth.brokerReachable ? "Broker running" : "Broker not reachable"}</Badge>
          {status && <Badge tone={single ? "warn" : "ok"}>{single ? "Local mode" : "Separated"}</Badge>}
          <button className="btn ghost small" onClick={() => { go("approvals"); setMenu(false); }}><Icon name="stop" size={15} /> Emergency controls</button>
          <button className="btn ghost small" onClick={logout}><Icon name="logout" size={15} /> Log out</button>
        </div>
      </aside>
      <div className="main" inert={menu}>
        <header className="topbar">
          <button className="btn ghost" aria-label="Menu" aria-expanded={menu} onClick={() => setMenu(!menu)}><Icon name="menu" /></button>
          <div className="brand"><span className="logo"><Icon name="shield" size={18} /></span> PirateBrig</div>
        </header>
        {modified && <TamperBanner groups={auth.modifiedGroups ?? []} onAccepted={async () => { setReviewing(false); await refresh(); }} />}
        <main id="main-content" tabIndex={-1}>{refreshError && <Callout tone="warn" title="Status could not be refreshed">{refreshError} <button className="link" onClick={refresh}>Try again</button></Callout>}{content}</main>
      </div>
    </div>
  );
}
