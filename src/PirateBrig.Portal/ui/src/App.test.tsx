// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { App, ApprovalsPage, ChatChannelsPage, ChangePassword, ClientsPage, CredentialsPage, GatewayConnectionPage, NewConnectionPage, NewGatewayConnectionPage } from "./App";
import { ToastHost } from "./ui";
import { EMPTY_DRAFT, demoDocument, draftDocument, editFormFrom, editedDocument, roleOn, slug, type Connection } from "./api";

type Route = (body: any) => unknown;

function mockApi(routes: Record<string, Route>) {
  const calls: { key: string; body: any; headers: Record<string, string> }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${url.replace("/api", "")}`;
    const body = init?.body ? JSON.parse(init.body as string) : undefined;
    calls.push({ key, body, headers: (init?.headers ?? {}) as Record<string, string> });
    const route = routes[key];
    const data: any = route ? route(body) : {};
    // A route can answer with a refusal: { __status: 401, error: {...} }.
    const status = data?.__status ?? 200;
    return { ok: status < 400, status, text: async () => JSON.stringify(data) } as Response;
  }));
  return calls;
}

const page = (node: ReactNode) => render(<ToastHost>{node}</ToastHost>);
afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.location.hash = ""; });

const installed = { brokerInstalled: true, adapterInstalled: true, configured: true, brokerStartedHere: true, mode: "local" };
const fullState = { ...installed, platform: "windows", root: "C:\\PirateBrig", currentSid: "S-1-5-21-1", insideCheckout: false, clients: ["codex"], adapterCommand: "C:\\PirateBrig\\mcp\\piratebrig-mcp.exe", startup: null };
const brokerStatus = { ready: true, isolation: "single-account", platform: "windows", gateway: "off", inventoryRevision: 0, enabledPhase: 7, providers: ["fixture", "ssh-linux"], extensions: [{ module: "maintenance", emergencyStop: false }] };
const loggedOut = { brokerReachable: true, initialized: true, authenticated: false, retryAfterSeconds: 0 };
const loggedIn = { brokerReachable: true, initialized: true, authenticated: true, retryAfterSeconds: 0, sealStatus: "intact", modifiedGroups: [] };
const password = "correct-horse-battery-1";
const empty = {
  "GET /status": () => brokerStatus, "GET /plans": () => ({ plans: [] }), "GET /inventory": () => ({ document: { resources: [], trustProfiles: [] } }),
  "GET /principals": () => ({ principals: [] }), "GET /policy": () => ({ rules: [] }), "GET /audit": () => ({ events: [] }), "GET /credentials": () => ({ credentials: [] }),
};
const needsSession = (calls: { key: string }[]) => calls.map(c => c.key).filter(k => !k.startsWith("GET /auth/") && !k.startsWith("GET /bootstrap/"));

describe("first run", () => {
  it("offers local setup without a login while nothing is configured, and asks for nothing that needs a session", async () => {
    let configured = false;
    const calls = mockApi({
      "GET /auth/state": () => ({ brokerReachable: false, initialized: false, authenticated: false, retryAfterSeconds: 0 }),
      "GET /bootstrap/state": () => ({ ...fullState, configured, brokerStartedHere: false }),
      "POST /bootstrap/config": () => { configured = true; return { written: [] }; },
      "POST /bootstrap/broker/start": () => ({ running: true }),
    });
    render(<App />);
    const button = await screen.findByRole("button", { name: "Set up and start" }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    expect(screen.getByText("Local mode")).toBeTruthy();
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(needsSession(calls)).toEqual([]);

    fireEvent.click(button);
    await waitFor(() => expect(calls.some(c => c.key === "POST /bootstrap/broker/start")).toBe(true), { timeout: 4000 });
    expect(calls.find(c => c.key === "POST /bootstrap/config")!.body).toEqual({ localMode: true, fixtureProvider: true });
  });

  it("does not offer to start or configure anything on a server", async () => {
    const calls = mockApi({
      "GET /auth/state": () => ({ brokerReachable: false, initialized: false, authenticated: false, retryAfterSeconds: 0 }),
      "GET /bootstrap/state": () => ({ brokerInstalled: true, adapterInstalled: true, configured: false, brokerStartedHere: false, mode: "server" }),
    });
    render(<App />);
    expect(await screen.findByText(/runs as a service/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Set up and start" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Start broker" })).toBeNull();
    expect(calls.some(c => c.key.startsWith("POST"))).toBe(false);
  });

  it("asks for a new password twice, sends it once, logs in and clears the fields", async () => {
    let auth: any = { brokerReachable: true, initialized: false, authenticated: false, retryAfterSeconds: 0 };
    const calls = mockApi({
      ...empty,
      "GET /auth/state": () => auth,
      "GET /bootstrap/state": () => (auth.authenticated ? fullState : installed),
      "POST /auth/initialize": () => ({ initialized: true }),
      "POST /auth/login": () => { auth = loggedIn; return { authenticated: true }; },
    });
    render(<App />);
    const first = await screen.findByLabelText("New password") as HTMLInputElement;
    const second = screen.getByLabelText("Repeat the password") as HTMLInputElement;
    const submit = screen.getByRole("button", { name: "Set password" }) as HTMLButtonElement;
    expect(first.type).toBe("password");
    expect(first.autocomplete).toBe("new-password");

    fireEvent.change(first, { target: { value: "short" } });
    fireEvent.change(second, { target: { value: "short" } });
    expect(submit.disabled).toBe(true);
    fireEvent.change(first, { target: { value: password } });
    fireEvent.change(second, { target: { value: password + "x" } });
    expect(submit.disabled).toBe(true);
    expect(screen.getByText(/do not match/)).toBeTruthy();
    fireEvent.change(second, { target: { value: password } });
    fireEvent.click(submit);

    expect(await screen.findByRole("button", { name: /Log out/ })).toBeTruthy();
    expect(calls.filter(c => c.key === "POST /auth/initialize").map(c => c.body)).toEqual([{ password }]);
    expect(calls.filter(c => c.key === "POST /auth/login").map(c => c.body)).toEqual([{ password }]);
    expect(document.body.innerHTML).not.toContain(password);
  });
});

describe("login", () => {
  it("shows only the login form without a session, then the portal with a local-mode badge", async () => {
    let auth: any = loggedOut;
    const calls = mockApi({
      ...empty,
      "GET /auth/state": () => auth,
      "GET /bootstrap/state": () => (auth.authenticated ? fullState : installed),
      "POST /auth/login": body => (body.password === password ? ((auth = loggedIn), { authenticated: true }) : { __status: 401, error: { code: "unauthorized", message: "The password was not accepted." } }),
    });
    render(<App />);
    const field = await screen.findByLabelText("Administrator password") as HTMLInputElement;
    expect(field.type).toBe("password");
    expect(field.autocomplete).toBe("current-password");
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(needsSession(calls)).toEqual([]);

    fireEvent.change(field, { target: { value: "wrong-password-000" } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(await screen.findByText("The password was not accepted.")).toBeTruthy();
    expect(field.value).toBe("");

    fireEvent.change(screen.getByLabelText("Administrator password"), { target: { value: password } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(await screen.findByRole("navigation")).toBeTruthy();
    expect(await screen.findByText("Local mode")).toBeTruthy();
    expect(document.body.innerHTML).not.toContain(password);

    // Every state-changing request carries the header the site requires; reads do not need it.
    for (const c of calls) expect(c.headers["X-PirateBrig-Request"]).toBe(c.key.startsWith("GET ") ? undefined : "1");
  });

  it("returns to the login form when the session ends in the middle of work", async () => {
    let auth: any = loggedIn;
    mockApi({
      ...empty,
      "GET /auth/state": () => auth,
      "GET /bootstrap/state": () => (auth.authenticated ? fullState : installed),
      "GET /credentials": () => { auth = loggedOut; return { __status: 401, error: { code: "unauthorized", message: "The session has ended. Log in again." } }; },
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Host credentials" }));
    expect(await screen.findByText(/Your session ended/)).toBeTruthy();
    expect(screen.getByLabelText("Administrator password")).toBeTruthy();
    expect(screen.queryByRole("navigation")).toBeNull();
  });

  it("logs out and clears the page", async () => {
    let auth: any = loggedIn;
    const calls = mockApi({
      ...empty,
      "GET /auth/state": () => auth,
      "GET /bootstrap/state": () => (auth.authenticated ? fullState : installed),
      "POST /auth/logout": () => { auth = loggedOut; return { authenticated: false }; },
    });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: /Log out/ }));
    expect(await screen.findByLabelText("Administrator password")).toBeTruthy();
    expect(calls.some(c => c.key === "POST /auth/logout")).toBe(true);
  });

  it("shows how many plans are waiting in the navigation", async () => {
    mockApi({
      ...empty,
      "GET /auth/state": () => loggedIn, "GET /bootstrap/state": () => fullState,
      "GET /plans": () => ({ plans: [{ id: "pl_1", action: "container.restart", resourceId: "demo", state: "awaiting_approval", digest: "sha256:x" }, { id: "pl_2", action: "x", resourceId: "demo", state: "consumed", digest: "sha256:y" }] }),
    });
    render(<App />);
    expect((await screen.findByLabelText("1 waiting")).textContent).toBe("1");
  });
});

describe("tamper seal", () => {
  function routes(holder: { auth: any }) {
    return { ...empty, "GET /auth/state": () => holder.auth, "GET /bootstrap/state": () => fullState, "POST /auth/reseal": () => { holder.auth = loggedIn; return { ok: true }; } };
  }

  it("blocks the portal until the administrator reviews or accepts a change made outside it", async () => {
    const holder = { auth: { ...loggedIn, sealStatus: "modified", modifiedGroups: ["policy", "startup-file"] } as any };
    const calls = mockApi(routes(holder));
    render(<App />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("access rules");
    expect(alert.textContent).toContain("broker.json");
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(calls.some(c => c.key === "POST /auth/reseal")).toBe(false);

    // Reviewing shows the configuration but keeps the warning in view.
    fireEvent.click(screen.getByRole("button", { name: "Review the configuration" }));
    expect(await screen.findByRole("navigation")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain("access rules");

    fireEvent.click(screen.getByRole("button", { name: "accept the current configuration" }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    expect(calls.filter(c => c.key === "POST /auth/reseal").length).toBe(1);
  });

  it("shows nothing when the seal is intact", async () => {
    mockApi(routes({ auth: loggedIn }));
    render(<App />);
    expect(await screen.findByRole("navigation")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("new connection", () => {
  const fingerprint = "SHA256:" + "F".repeat(43);
  const routes = () => ({
    "GET /inventory": () => ({ document: { resources: [{ id: "taken", displayName: "Taken", kind: "linux", enabled: true, criticality: "normal" }], trustProfiles: [] } }),
    "GET /credentials": () => ({ credentials: [{ reference: "cred-a", kind: "ssh-private-key", status: "active", generation: 1 }, { reference: "cred-old", kind: "password", status: "revoked", generation: 2 }] }),
    "GET /principals": () => ({ principals: [{ id: "agent", status: "active" }] }),
    "POST /connections/probe": () => ({ address: "192.0.2.20", port: 22, reachable: true, algorithm: "ssh-ed25519", fingerprint, pinned: false }),
    "POST /inventory/preview": () => ({ added: ["media-server"], changed: [], applied: false }),
    "POST /inventory/import": () => ({ added: ["media-server"], changed: [], applied: true }),
    "POST /policy/grant": () => ({ granted: 12 }),
    "POST /connections/media-server/test": () => ({ resourceId: "media-server", providerId: "ssh-linux", enabled: false, reachable: true, hostKey: "verified", authenticated: true, latencyMs: 12, credential: "bound" }),
    "POST /resources/media-server/enabled": () => ({ enabled: true }),
  });
  const next = () => fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  const cont = () => screen.getByRole("button", { name: "Continue" }) as HTMLButtonElement;

  it("walks from type to a verified connection, and a fetched host key must be confirmed by the administrator", async () => {
    const go = vi.fn();
    const calls = mockApi(routes());
    page(<NewConnectionPage go={go} status={brokerStatus as any} />);
    fireEvent.click(await screen.findByRole("button", { name: /Docker host/ }));

    // Details: the id follows the name, and an id that exists is refused.
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Taken" } });
    expect(await screen.findByText(/already exists/)).toBeTruthy();
    expect(cont().disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Media Server" } });
    expect((screen.getByLabelText("Id") as HTMLInputElement).value).toBe("media-server");
    expect(cont().disabled).toBe(true); // no address yet
    fireEvent.change(screen.getByLabelText("IP address"), { target: { value: "192.0.2.20" } });
    next();

    // Authentication: only active credentials are offered.
    const credential = await screen.findByLabelText("Credential for reading") as HTMLSelectElement;
    await waitFor(() => expect([...credential.options].map(o => o.value)).toEqual(["", "cred-a"]));
    expect(cont().disabled).toBe(true);
    fireEvent.change(credential, { target: { value: "cred-a" } });
    next();

    // Host identity: fetching fills the field but does not let you continue until you say you compared it.
    fireEvent.click(await screen.findByRole("button", { name: /Fetch the key/ }));
    await waitFor(() => expect((screen.getByLabelText("Host key fingerprint") as HTMLInputElement).value).toBe(fingerprint));
    expect(calls.find(c => c.key === "POST /connections/probe")!.body).toEqual({ address: "192.0.2.20", port: 22 });
    expect(screen.getByText(/proves nothing by itself/)).toBeTruthy();
    expect(cont().disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/I compared it with what the host itself shows/));
    expect(cont().disabled).toBe(false);
    next();

    // Access.
    fireEvent.change(await screen.findByLabelText("Access for agent"), { target: { value: "observer" } });
    next();

    // Review, create, verify.
    expect(await screen.findByText(/fetched and confirmed/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Create connection" }));
    const enable = await screen.findByRole("button", { name: "Switch on" });
    const imported = calls.find(c => c.key === "POST /inventory/import")!.body.document;
    expect(imported.resources[0]).toMatchObject({ id: "media-server", enabled: false, kind: "docker-host" });
    expect(imported.resources[0].endpoints[0]).toMatchObject({ providerId: "ssh-linux", approvedAddresses: ["192.0.2.20"], trustProfileId: "pin-media-server" });
    expect(imported.resources[0].credentialBindings).toEqual([{ endpointId: "media-server-ssh", purpose: "observe", credentialRef: "cred-a" }]);
    expect(imported.trustProfiles[0]).toEqual({ id: "pin-media-server", kind: "ssh-host-key", fingerprints: [fingerprint], provenance: "fetched-and-confirmed" });
    expect(calls.find(c => c.key === "POST /policy/grant")!.body).toEqual({ principalId: "agent", role: "observer", resourceSelector: "id:media-server", includeLogs: false });
    // It is switched on only by the administrator, after the check.
    expect(calls.some(c => c.key === "POST /resources/media-server/enabled")).toBe(false);
    fireEvent.click(enable);
    await waitFor(() => expect(go).toHaveBeenCalledWith("hosts/media-server"));
  });

  it("keeps a connection off when the check fails, and sends a new secret once", async () => {
    const calls = mockApi({ ...routes(), "POST /credentials": () => ({ reference: "cred-media-server", status: "active" }),
      "POST /connections/media-server/test": () => ({ resourceId: "media-server", providerId: "ssh-linux", enabled: false, reachable: true, hostKey: "failed", credential: "bound" }) });
    page(<NewConnectionPage go={vi.fn()} status={brokerStatus as any} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Linux host/ }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Media Server" } });
    fireEvent.change(screen.getByLabelText("IP address"), { target: { value: "192.0.2.20" } });
    next();
    fireEvent.click(await screen.findByRole("button", { name: "Add a new one" }));
    fireEvent.change(screen.getByLabelText("Username on the host"), { target: { value: "brig" } });
    fireEvent.change(screen.getByLabelText("Secret"), { target: { value: "s3cret-key-material" } });
    next();
    // A fingerprint typed by hand needs no fetch and no extra confirmation.
    fireEvent.change(await screen.findByLabelText("Host key fingerprint"), { target: { value: "not-a-fingerprint" } });
    expect(cont().disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Host key fingerprint"), { target: { value: fingerprint } });
    next();
    await screen.findByLabelText("Access for agent");
    next();
    fireEvent.click(await screen.findByRole("button", { name: "Create connection" }));

    expect(await screen.findByText(/presented a different key/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Switch on" })).toBeNull();
    expect(calls.filter(c => c.key === "POST /credentials").map(c => c.body)).toEqual([{ reference: "cred-media-server", kind: "ssh-private-key", username: "brig", secret: "s3cret-key-material" }]);
    expect(document.body.innerHTML).not.toContain("s3cret-key-material");
    expect(calls.find(c => c.key === "POST /inventory/import")!.body.document.trustProfiles[0].provenance).toBe("admin-entered");
    expect(calls.some(c => c.key === "POST /connections/probe")).toBe(false);
  });

  it("offers the demo type only when the demo provider is on", async () => {
    mockApi(routes());
    page(<NewConnectionPage go={vi.fn()} status={{ ...brokerStatus, providers: ["ssh-linux"] } as any} />);
    expect(await screen.findByText(/Turn on the demo provider/)).toBeTruthy();
    expect(screen.queryByLabelText("Demo connection id")).toBeNull();
  });
});

describe("credentials form", () => {
  it("sends the secret once and clears it from the page", async () => {
    const calls = mockApi({ "GET /credentials": () => ({ credentials: [] }), "POST /credentials": () => ({ reference: "cred-a", status: "active" }) });
    page(<CredentialsPage />);
    fireEvent.change(screen.getByLabelText("Reference"), { target: { value: "cred-a" } });
    const secret = screen.getByLabelText("Secret") as HTMLTextAreaElement;
    fireEvent.change(secret, { target: { value: "s3cret-value" } });
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /credentials")).toBe(true));
    expect(calls.find(c => c.key === "POST /credentials")!.body.secret).toBe("s3cret-value");
    expect(secret.value).toBe("");
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("done"));
    expect(document.body.textContent).not.toContain("s3cret-value");
  });

  it("keeps the register button disabled without a reference and a secret", () => {
    mockApi({ "GET /credentials": () => ({ credentials: [] }) });
    page(<CredentialsPage />);
    expect((screen.getByRole("button", { name: "Register" }) as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("client tokens", () => {
  it("shows a new token once, with a warning, and never in the list", async () => {
    const token = "pbt_0123456789ab_" + "T".repeat(43);
    let tokens: any[] = [];
    mockApi({
      "GET /tokens": () => ({ tokens }),
      "POST /tokens": body => { tokens = [{ id: "0123456789ab", principalId: body.principalId, label: body.label, createdAt: "2026-11-25T12:00:00Z" }]; return { token, id: "0123456789ab", principalId: body.principalId, label: body.label }; },
    });
    page(<ClientsPage state={{ ...fullState, mode: "server" } as any} status={{ ...brokerStatus, gateway: "enabled" } as any} />);
    // On a server there is nothing to register locally, and the SSH route is offered first.
    expect(screen.queryByRole("button", { name: /Register with/ })).toBeNull();
    expect(screen.getByText("Over SSH")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Client identity"), { target: { value: "client-laptop" } });
    fireEvent.change(screen.getByLabelText("Label"), { target: { value: "Laptop" } });
    fireEvent.click(screen.getByRole("button", { name: "Create token" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/only time it is shown/)).toBeTruthy();
    expect(within(dialog).getByLabelText("Token").textContent).toBe(token);

    fireEvent.click(within(dialog).getByRole("button", { name: "I have copied it" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(document.body.innerHTML).not.toContain(token);
    expect(await screen.findByText("Laptop")).toBeTruthy();
  });
});

describe("plan approval", () => {
  const digest = "sha256:" + "ab12cd34ef56".padEnd(64, "0");
  const routes = {
    "GET /plans": () => ({ plans: [{ id: "pl_1", action: "container.restart", resourceId: "demo-linux-01", state: "awaiting_approval", digest, requester: "agent" }] }),
    "GET /operations": () => ({ operations: [{ id: "op_1", planId: "pl_0", state: "needs_attention", verificationStatus: "unknown" }] }),
    "GET /windows": () => ({ windows: [] }),
    "GET /plans/pl_1": () => ({ planId: "pl_1", digest, state: "awaiting_approval", canonical: JSON.stringify({ action: "container.restart", nativeSubject: "abc" }) }),
    "POST /plans/pl_1/approve": () => ({ state: "approved" }),
    "POST /operations/op_1/reconcile": () => ({ state: "failed" }),
    "POST /emergency-stop": () => ({ engaged: true }),
  };
  const refresh = async () => {};

  it("needs no typing: it sends the digest of the plan that was on screen", async () => {
    const calls = mockApi(routes);
    page(<ApprovalsPage status={brokerStatus as any} refresh={refresh} />);
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    const approve = await screen.findByRole("button", { name: "Approve once" }) as HTMLButtonElement;
    expect(screen.getByText(/nativeSubject/)).toBeTruthy(); // the canonical plan is shown
    expect(screen.queryByLabelText("Digest confirmation")).toBeNull();
    expect(approve.disabled).toBe(false);
    fireEvent.click(approve);
    await waitFor(() => expect(calls.some(c => c.key === "POST /plans/pl_1/approve")).toBe(true));
    expect(calls.find(c => c.key === "POST /plans/pl_1/approve")!.body).toEqual({ digest });
  });

  it("explains local mode, and blocks approval while the emergency stop is engaged", async () => {
    mockApi(routes);
    page(<ApprovalsPage status={{ ...brokerStatus, extensions: [{ module: "maintenance", emergencyStop: true }] } as any} refresh={refresh} />);
    expect(await screen.findByText(/Emergency stop is engaged/)).toBeTruthy();
    expect(screen.getByText(/Local mode: the AI agents run as the same account/)).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    const approve = await screen.findByRole("button", { name: "Approve once" }) as HTMLButtonElement;
    expect(approve.disabled).toBe(true);
    expect(screen.getByRole("button", { name: /Resume changes/ })).toBeTruthy();
  });

  it("asks before the emergency stop and settles an unknown outcome without resending", async () => {
    const calls = mockApi(routes);
    page(<ApprovalsPage status={brokerStatus as any} refresh={refresh} />);
    fireEvent.click(await screen.findByRole("button", { name: /Emergency stop/ }));
    expect(calls.some(c => c.key === "POST /emergency-stop")).toBe(false);
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Stop everything" }));
    await waitFor(() => expect(calls.find(c => c.key === "POST /emergency-stop")?.body).toEqual({ engaged: true }));

    fireEvent.click(await screen.findByRole("button", { name: "Settle" }));
    const dialog = await screen.findByRole("dialog", { name: "Settle operation" });
    expect(dialog.textContent).toContain("Nothing is re-sent");
    fireEvent.click(within(dialog).getByRole("button", { name: "It did not happen" }));
    await waitFor(() => expect(calls.find(c => c.key === "POST /operations/op_1/reconcile")?.body).toEqual({ outcome: "failed" }));
  });
});

describe("password change", () => {
  it("needs the current password and a matching new one, and clears all three fields", async () => {
    const calls = mockApi({ "POST /auth/password": () => ({ changed: true }) });
    const refresh = vi.fn(async () => {});
    render(<ChangePassword refresh={refresh} />);
    const current = screen.getByLabelText("Current password") as HTMLInputElement;
    const first = screen.getByLabelText("New password") as HTMLInputElement;
    const second = screen.getByLabelText("Repeat the new password") as HTMLInputElement;
    const submit = screen.getByRole("button", { name: "Change password" }) as HTMLButtonElement;
    fireEvent.change(first, { target: { value: password } });
    fireEvent.change(second, { target: { value: password } });
    expect(submit.disabled).toBe(true);
    fireEvent.change(current, { target: { value: "old-password-000" } });
    fireEvent.click(submit);
    await waitFor(() => expect(refresh).toHaveBeenCalled());
    expect(calls.find(c => c.key === "POST /auth/password")!.body).toEqual({ currentPassword: "old-password-000", newPassword: password });
    expect([current.value, first.value, second.value]).toEqual(["", "", ""]);
    expect(document.body.innerHTML).not.toContain(password);
  });
});

describe("documents built by the portal", () => {
  it("builds a new connection switched off, on the SSH provider, with only the capabilities asked for", () => {
    const doc = draftDocument({ ...EMPTY_DRAFT, id: "lab-1", name: "Lab", address: " 192.0.2.44 ", port: "2222", tags: "Media, lab ", docker: false, processes: false, changes: false,
      services: [{ name: "web", unit: "nginx.service" }, { name: "", unit: "" }], observeCredential: "cred-a", fingerprint: "SHA256:" + "x".repeat(43) + " " });
    const r = doc.resources[0];
    expect(r.enabled).toBe(false);
    expect(r.kind).toBe("linux");
    expect(r.tags).toEqual(["media", "lab"]);
    expect(r.endpoints[0]).toMatchObject({ providerId: "ssh-linux", approvedAddresses: ["192.0.2.44"], port: 2222, trustProfileId: "pin-lab-1" });
    expect(r.credentialBindings).toEqual([{ endpointId: "lab-1-ssh", purpose: "observe", credentialRef: "cred-a" }]);
    expect(r.services).toEqual([{ id: "s_web", name: "web", unit: "nginx.service" }]);
    expect(r.requestedCapabilities).toEqual(["connectivity", "system.metrics", "system.logs", "systemd.services"]);
    expect(doc.trustProfiles[0]).toMatchObject({ fingerprints: ["SHA256:" + "x".repeat(43)], provenance: "admin-entered" });

    const withChanges = draftDocument({ ...EMPTY_DRAFT, id: "lab-2", docker: true, changes: true, operateCredential: "cred-op", observeCredential: "cred-a" }).resources[0];
    expect(withChanges.requestedCapabilities).toEqual(expect.arrayContaining(["docker.observe", "docker.control", "systemd.control"]));
    expect(withChanges.credentialBindings.map(b => b.purpose)).toEqual(["observe", "operate"]);
    expect(demoDocument().resources[0].endpoints[0].providerId).toBe("fixture");
    expect(slug("  My Media_Server!! ")).toBe("my-media-server");
  });

  it("edits a stored connection in place using its own ids and never touches the pin", () => {
    // A connection as the command-line tool might have created it: none of the portal's naming.
    const stored: Connection = {
      id: "nas", displayName: "NAS", kind: "linux", enabled: true, criticality: "high", environment: "prod", description: "Storage", tags: ["storage"],
      endpoints: [{ id: "ep-nas-primary", protocol: "ssh", hostname: "nas.example.invalid", approvedAddresses: ["192.0.2.9"], port: 22, providerId: "ssh-linux", trustProfileId: "trust-nas" }],
      credentialBindings: [{ endpointId: "ep-nas-primary", purpose: "observe", credentialRef: "cred-nas", generation: 3 }],
      services: [{ id: "svc_smb_custom", name: "smb", unit: "smbd.service" }], requestedCapabilities: ["connectivity", "system.metrics", "systemd.services", "system.processes"],
    };
    const form = editFormFrom(stored);
    expect(form).toMatchObject({ name: "NAS", address: "192.0.2.9", port: "22", docker: false, processes: true, changes: false, observeCredential: "cred-nas" });

    const doc = editedDocument(stored, { ...form, address: "192.0.2.10", services: [...form.services, { name: "nfs", unit: "nfs-server.service" }] });
    const r = doc.resources[0];
    expect(r).toMatchObject({ id: "nas", enabled: true, kind: "linux", environment: "prod", description: "Storage" });
    expect(r.endpoints[0]).toMatchObject({ id: "ep-nas-primary", hostname: "nas.example.invalid", approvedAddresses: ["192.0.2.10"], trustProfileId: "trust-nas" });
    expect(r.credentialBindings).toEqual([{ endpointId: "ep-nas-primary", purpose: "observe", credentialRef: "cred-nas" }]);
    expect(r.services).toEqual([{ id: "svc_smb_custom", name: "smb", unit: "smbd.service" }, { id: "s_nfs", name: "nfs", unit: "nfs-server.service" }]);
    expect("trustProfiles" in doc).toBe(false);
  });

  it("reads a role from an identity's rules", () => {
    const rule = (action: string, selector = "id:nas", effect = "allow") => ({ id: action, principalId: "agent", effect, action, resourceSelector: selector, childSelector: "*" });
    expect(roleOn([], "agent", "nas")).toBe("none");
    expect(roleOn([rule("health.read")], "agent", "nas")).toBe("observer");
    expect(roleOn([rule("health.read"), rule("plan.create")], "agent", "nas")).toBe("operator");
    expect(roleOn([rule("health.read", "id:other")], "agent", "nas")).toBe("none");
    expect(roleOn([rule("health.read", "id:nas", "deny")], "agent", "nas")).toBe("none");
  });
});

// ---------- connections of every type (ADR 029, 030) ----------

const connectors = [
  { type: "ssh", title: "SSH", description: "Run commands on a host over SSH.", requiresSecret: true, remember: true, operations: [{ name: "exec", title: "Run a command", description: "", risk: "unbounded", readOnly: false, tool: "ssh_exec" }] },
  { type: "demo", title: "Demo store", description: "A synthetic store.", requiresSecret: false, remember: true, operations: [{ name: "read", title: "Read a value", description: "", risk: "read", readOnly: true, tool: "demo_read" }, { name: "write", title: "Write a value", description: "", risk: "write", readOnly: false, tool: "demo_write" }] },
];

describe("new connection of any type", () => {
  const fingerprint = "SHA256:" + "F".repeat(43);

  it("offers every connector type and sends an SSH configuration with rules, the secret once, only after a fetched host key is confirmed", async () => {
    const go = vi.fn();
    const calls = mockApi({
      "GET /connectors": () => ({ connectors }),
      "GET /gateway/connections": () => ({ connections: [{ id: "taken", type: "ssh", name: "Taken", enabled: false, revision: 1, hasSecret: true, createdAt: "2026-12-02T00:00:00Z", updatedAt: "2026-12-02T00:00:00Z", grants: 0 }] }),
      "POST /connections/probe": () => ({ address: "192.0.2.20", port: 22, reachable: true, algorithm: "ssh-ed25519", fingerprint, pinned: false }),
      "POST /gateway/connections": () => ({ connection: { id: "web-server" } }),
    });
    page(<NewGatewayConnectionPage go={go} />);
    expect(await screen.findByRole("button", { name: /SSH/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Demo store/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Linux host \(managed\)/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^SSH/ }));
    fireEvent.click(screen.getByLabelText("Show all settings"));

    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Taken" } });
    expect(await screen.findByText(/already exists/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Web Server" } });
    expect((screen.getByLabelText("Id") as HTMLInputElement).value).toBe("web-server");
    const create = screen.getByRole("button", { name: "Create connection" }) as HTMLButtonElement;

    fireEvent.change(screen.getByLabelText("IP address"), { target: { value: "192.0.2.20" } });
    fireEvent.change(screen.getByLabelText("User on the host"), { target: { value: "brig" } });
    // PirateBrig makes the key by default; pasting one is the other choice.
    expect(screen.queryByLabelText("Secret")).toBeNull();
    fireEvent.click(screen.getByLabelText(/I have a private key to paste/));
    fireEvent.change(screen.getByLabelText("Secret"), { target: { value: "-----BEGIN KEY-----synthetic" } });
    fireEvent.change(screen.getByLabelText("Allowed commands"), { target: { value: "ls -la /var/log/[a-z.]+\n\nuptime\n" } });
    fireEvent.change(screen.getByLabelText("Blocked commands"), { target: { value: "rm .*" } });

    // A key read from the network cannot be used until the administrator says they compared it with the host.
    fireEvent.click(screen.getByRole("button", { name: /Fetch the key/ }));
    await waitFor(() => expect((screen.getByLabelText("Host key fingerprint") as HTMLInputElement).value).toBe(fingerprint));
    expect(screen.getByText(/proves nothing by itself/)).toBeTruthy();
    expect(create.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/I compared it with what the host itself shows/));
    expect(create.disabled).toBe(false);

    fireEvent.click(create);
    await waitFor(() => expect(go).toHaveBeenCalledWith("connections/web-server"));
    const sent = calls.find(c => c.key === "POST /gateway/connections")!.body;
    expect(sent).toMatchObject({ id: "web-server", type: "ssh", name: "Web Server", secret: "-----BEGIN KEY-----synthetic" });
    expect(sent.config).toEqual({ address: "192.0.2.20", port: 22, username: "brig", fingerprint, authentication: "key", allow: ["ls -la /var/log/[a-z.]+", "uptime"], deny: ["rm .*"], acknowledgeRisky: false });
    expect(document.body.innerHTML).not.toContain("synthetic");
  });

  it("sends the demo configuration as lists of keys", async () => {
    const go = vi.fn();
    const calls = mockApi({ "GET /connectors": () => ({ connectors }), "GET /gateway/connections": () => ({ connections: [] }), "POST /gateway/connections": () => ({ connection: { id: "store" } }) });
    page(<NewGatewayConnectionPage go={go} />);
    fireEvent.click(await screen.findByRole("button", { name: /Demo store/ }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Store" } });
    fireEvent.change(screen.getByLabelText("Allowed keys"), { target: { value: "alpha\nbeta" } });
    fireEvent.change(screen.getByLabelText("Blocked keys"), { target: { value: "secret" } });
    fireEvent.click(screen.getByRole("button", { name: "Create connection" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections")).toBe(true));
    expect(calls.find(c => c.key === "POST /gateway/connections")!.body.config).toEqual({ allowedKeys: ["alpha", "beta"], blockedKeys: ["secret"] });
  });
});

describe("permissions", () => {
  const connection = { id: "box", type: "ssh", name: "Box", enabled: true, revision: 3, hasSecret: true, createdAt: "2026-12-02T00:00:00Z", updatedAt: "2026-12-02T00:00:00Z", grants: 1 };
  const inHours = (h: number) => new Date(Date.now() + h * 3600_000).toISOString();
  const routes = (grants: any[]) => ({
    "GET /connectors": () => ({ connectors }),
    "GET /gateway/connections/box": () => ({ connection, config: { address: "192.0.2.5", port: 22, username: "brig", fingerprint, authentication: "key", allow: ["uptime"], deny: ["rm .*"], acknowledgeRisky: false } }),
    "GET /grants?connectionId=box": () => ({ grants }),
    "GET /principals": () => ({ principals: [{ id: "claude-code", status: "active" }, { id: "codex", status: "active" }] }),
    "POST /grants": () => ({ grant: { id: "g_new" } }),
    "POST /grants/g_1/revoke": () => ({ revoked: true }),
    "DELETE /grants/g_1": () => ({ deleted: true }),
    "DELETE /grants/g_2": () => ({ deleted: true }),
  });
  const fingerprint = "SHA256:" + "A".repeat(43);

  async function openPermissions() {
    render(<ToastHost><GatewayConnectionPage id="box" go={vi.fn()} /></ToastHost>);
    fireEvent.click(await screen.findByRole("tab", { name: "Permissions" }));
  }

  it("grants a temporary allow-all in one click and shows what is in effect, with its countdown", async () => {
    const calls = mockApi(routes([{ id: "g_1", principalId: "codex", connectionId: "box", operation: "*", mode: "allow", allowAll: true, rawShell: false, startsAt: inHours(-1), expiresAt: inHours(1.5), createdAt: inHours(-1), note: "", revokedAt: null, active: true }]));
    await openPermissions();
    expect(await screen.findByText("unrestricted")).toBeTruthy();
    expect(screen.getByText(/Unrestricted access is active/)).toBeTruthy();
    expect(screen.getByText(/in 1 h 30 min|in 1 h 29 min/)).toBeTruthy();

    fireEvent.click(await screen.findByRole("button", { name: "Allow all for 2 hours" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /grants")).toBe(true));
    expect(calls.find(c => c.key === "POST /grants")!.body).toEqual({ principalId: "claude-code", connectionId: "box", operation: "*", mode: "allow", allowAll: true, rawShell: false, hours: 2 });

    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /grants/g_1/revoke")).toBe(true));
  });

  it("deletes an ended permission at once, and asks before deleting one that is still in effect", async () => {
    let grants: any[] = [
      { id: "g_1", principalId: "codex", connectionId: "box", operation: "exec", mode: "allow", allowAll: false, rawShell: false, startsAt: inHours(-3), expiresAt: null, createdAt: inHours(-3), note: "", revokedAt: null, active: true },
      { id: "g_2", principalId: "claude-code", connectionId: "box", operation: "*", mode: "allow", allowAll: true, rawShell: false, startsAt: inHours(-5), expiresAt: inHours(-1), createdAt: inHours(-5), note: "", revokedAt: null, active: false },
    ];
    const calls = mockApi({ ...routes([]), "GET /grants?connectionId=box": () => ({ grants }), "DELETE /grants/g_2": () => { grants = grants.filter(g => g.id !== "g_2"); return { deleted: true }; }, "DELETE /grants/g_1": () => { grants = grants.filter(g => g.id !== "g_1"); return { deleted: true }; } });
    await openPermissions();
    await screen.findByText("allowed within the rules");
    // The ended one is hidden until asked for, and has no Revoke.
    expect(screen.queryByLabelText("Delete permission g_2")).toBeNull();
    fireEvent.click(screen.getByLabelText(/Show ended and revoked permissions/));
    fireEvent.click(await screen.findByLabelText("Delete permission g_2"));
    await waitFor(() => expect(calls.some(c => c.key === "DELETE /grants/g_2")).toBe(true));
    await waitFor(() => expect(screen.queryByLabelText("Delete permission g_2")).toBeNull());

    // One still in effect asks first, and nothing is sent until the answer is yes.
    fireEvent.click(screen.getByLabelText("Delete permission g_1"));
    const dialog = await screen.findByRole("dialog", { name: "Delete this permission?" });
    expect(calls.some(c => c.key === "DELETE /grants/g_1")).toBe(false);
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(calls.some(c => c.key === "DELETE /grants/g_1")).toBe(true));
    expect(await screen.findByText("No agent has access")).toBeTruthy();
  });

  it("shows a spinner while a connection's settings are being saved, and not before", async () => {
    let finish: () => void = () => {};
    const slow = new Promise<void>(r => { finish = r; });
    const calls = mockApi({ ...routes([]), "POST /gateway/connections/box": () => ({ connection }) });
    // The helper's routes answer at once, so hold the save's response here.
    const base = globalThis.fetch as unknown as (u: string, i?: RequestInit) => Promise<Response>;
    vi.stubGlobal("fetch", vi.fn(async (u: string, i?: RequestInit) => { if (i?.method === "POST" && u.endsWith("/gateway/connections/box")) await slow; return base(u, i); }));
    await openPermissions();
    fireEvent.click(screen.getByRole("tab", { name: "Settings" }));
    const save = await screen.findByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(screen.queryByRole("progressbar")).toBeNull();
    fireEvent.click(save);
    expect(await screen.findByRole("progressbar", { name: "Saving" })).toBeTruthy();
    const saving = screen.getByRole("button", { name: /Saving/ }) as HTMLButtonElement;
    expect(saving.disabled).toBe(true);
    finish();
    await waitFor(() => expect(screen.queryByRole("progressbar")).toBeNull());
    expect(calls.length).toBeGreaterThan(0);
  });

  it("makes a narrow, permanent permission by default and offers raw shell only with allow-all", async () => {
    const calls = mockApi(routes([]));
    await openPermissions();
    expect(await screen.findByText("No agent has access")).toBeTruthy();
    expect(screen.queryByLabelText(/Also allow raw shell/)).toBeNull();
    fireEvent.change(screen.getByLabelText("Agent"), { target: { value: "codex" } });
    fireEvent.change(screen.getByLabelText("Operation"), { target: { value: "exec" } });
    fireEvent.click(screen.getByRole("button", { name: "Add permission" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /grants")).toBe(true));
    expect(calls.find(c => c.key === "POST /grants")!.body).toEqual({ principalId: "codex", connectionId: "box", operation: "exec", mode: "allow", allowAll: false, rawShell: false, hours: null });

    fireEvent.click(screen.getByLabelText(/Unrestricted: allow everything/));
    expect(screen.getByLabelText(/Also allow raw shell/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText(/Also allow raw shell/));
    fireEvent.change(screen.getByLabelText("Hours"), { target: { value: "2" } });
    fireEvent.click(screen.getByRole("button", { name: "Add permission" }));
    await waitFor(() => expect(calls.filter(c => c.key === "POST /grants").length).toBe(2));
    expect(calls.filter(c => c.key === "POST /grants")[1].body).toMatchObject({ allowAll: true, rawShell: true, hours: 2, mode: "allow", operation: "exec" });
    // Choosing ask or refuse takes allow-all away: they cannot be combined.
    fireEvent.change(screen.getByLabelText("What happens"), { target: { value: "deny" } });
    expect(screen.queryByLabelText(/Unrestricted: allow everything/)).toBeNull();
  });

  it("tests a command against the rules without running it", async () => {
    const calls = mockApi({ ...routes([]), "POST /gateway/connections/box/check": () => ({ verdict: "blocked", summary: "run on Box: rm -rf /", reason: "matches a deny rule", underAllowAll: "blocked" }) });
    await openPermissions();
    fireEvent.click(screen.getByRole("tab", { name: "Rule tester" }));
    fireEvent.change(await screen.findByLabelText("Command words"), { target: { value: "rm\n-rf\n/\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("Always refused")).toBeTruthy();
    expect(calls.find(c => c.key === "POST /gateway/connections/box/check")!.body).toEqual({ operation: "exec", arguments: { argv: ["rm", "-rf", "/"] } });
  });
});

describe("requests from agents", () => {
  const row = (over: object = {}) => ({ id: "ap_1", principalId: "claude-code", connectionId: "box", operation: "exec", digest: "sha256:" + "cd34ef56ab12".padEnd(64, "0"), summary: "run on Box: systemctl restart nginx", reason: "the site is down", risk: 3, state: "pending", createdAt: "2026-12-02T00:00:00Z", expiresAt: new Date(Date.now() + 20 * 60000).toISOString(), ...over });
  const routes = (risk = 3, remember = true) => ({
    "GET /plans": () => ({ plans: [] }), "GET /operations": () => ({ operations: [] }), "GET /windows": () => ({ windows: [] }),
    "GET /approvals?state=pending": () => ({ approvals: [row({ risk })] }),
    "GET /approvals/ap_1": () => ({ approval: row({ risk }), arguments: { argv: ["systemctl", "restart", "nginx"] }, remember, digestRequired: risk >= 2 }),
    "POST /approvals/ap_1/decide": () => ({ approval: row() }),
  });

  it("shows exactly what will run, asks for no typing, and sends the digest it showed with each kind of yes", async () => {
    const calls = mockApi(routes());
    page(<ApprovalsPage status={brokerStatus as any} refresh={async () => {}} />);
    expect(await screen.findByText("run on Box: systemctl restart nginx")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: "Review" })[0]);
    expect(await screen.findByText(/"systemctl"/)).toBeTruthy();
    expect(screen.getByText("the site is down")).toBeTruthy();
    expect(screen.getByText(/can change or destroy things/)).toBeTruthy();
    expect(screen.queryByLabelText("Digest confirmation")).toBeNull();

    const once = screen.getByRole("button", { name: "Approve once" }) as HTMLButtonElement;
    const remember = screen.getByRole("button", { name: "Always allow exactly this" }) as HTMLButtonElement;
    expect(once.disabled).toBe(false);
    expect(remember.disabled).toBe(false);

    fireEvent.click(remember);
    await waitFor(() => expect(calls.some(c => c.key === "POST /approvals/ap_1/decide")).toBe(true));
    expect(calls.find(c => c.key === "POST /approvals/ap_1/decide")!.body).toEqual({ approve: true, scope: "remember", hours: null, digest: "sha256:" + "cd34ef56ab12".padEnd(64, "0") });
  });

  it("lets the person open some words of a command, offers only choices a word fits, and sends one choice per word", async () => {
    const argv = ["journalctl", "-u", "nginx", "-n", "50", "a b"];
    const calls = mockApi({ ...routes(), "GET /approvals/ap_1": () => ({ approval: row(), arguments: { argv }, remember: true, pattern: true, digestRequired: true }) });
    page(<ApprovalsPage status={brokerStatus as any} refresh={async () => {}} />);
    fireEvent.click((await screen.findAllByRole("button", { name: "Review" }))[0]);
    const choose = async (n: number, w: string) => await screen.findByLabelText(`Word ${n}: ${w}`) as HTMLSelectElement;
    const send = await screen.findByRole("button", { name: "Always allow this pattern" }) as HTMLButtonElement;
    expect(send.disabled).toBe(true); // nothing is open yet: that would be "exactly this"
    expect((await choose(1, "journalctl")).disabled).toBe(true); // the program cannot be opened
    // A number is not offered for a word that is not one, and nothing is offered for a word with a space in it.
    const optionOf = (sel: HTMLSelectElement, label: string) => [...sel.options].find(o => o.textContent === label)!;
    expect(optionOf(await choose(3, "nginx"), "any number").disabled).toBe(true);
    expect(optionOf(await choose(5, "50"), "any number").disabled).toBe(false);
    expect(optionOf(await choose(6, "a b"), "any name").disabled).toBe(true);
    expect(optionOf(await choose(4, "-n"), "any name").disabled).toBe(true); // an option is not a name

    fireEvent.change(await choose(3, "nginx"), { target: { value: "name" } });
    fireEvent.change(await choose(5, "50"), { target: { value: "number" } });
    expect(screen.getByLabelText("Pattern preview").textContent).toBe("journalctl -u <any name> -n <any number> a b");
    expect(send.disabled).toBe(false);
    fireEvent.click(send);
    await waitFor(() => expect(calls.some(c => c.key === "POST /approvals/ap_1/decide")).toBe(true));
    expect(calls.find(c => c.key === "POST /approvals/ap_1/decide")!.body).toEqual({
      approve: true, scope: "pattern", hours: null, digest: "sha256:" + "cd34ef56ab12".padEnd(64, "0"), pattern: ["exact", "exact", "name", "exact", "number", "exact"],
    });
  });

  it("offers no pattern for a request that has none to offer", async () => {
    mockApi(routes());
    page(<ApprovalsPage status={brokerStatus as any} refresh={async () => {}} />);
    fireEvent.click((await screen.findAllByRole("button", { name: "Review" }))[0]);
    await screen.findByRole("button", { name: "Approve once" });
    expect(screen.queryByRole("button", { name: "Always allow this pattern" })).toBeNull();
  });

  it("denies without a digest and needs none for a read", async () => {
    const calls = mockApi(routes(0, false));
    page(<ApprovalsPage status={brokerStatus as any} refresh={async () => {}} />);
    fireEvent.click((await screen.findAllByRole("button", { name: "Review" }))[0]);
    await screen.findByRole("button", { name: "Approve once" });
    expect(screen.queryByLabelText("Digest confirmation")).toBeNull();
    expect(screen.queryByRole("button", { name: "Always allow exactly this" })).toBeNull();
    expect((screen.getByRole("button", { name: "Approve once" }) as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Deny" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /approvals/ap_1/decide")).toBe(true));
    expect(calls.find(c => c.key === "POST /approvals/ap_1/decide")!.body).toMatchObject({ approve: false, scope: "deny", digest: null });
  });

  it("cannot approve while the emergency stop is engaged", async () => {
    mockApi(routes(0));
    page(<ApprovalsPage status={{ ...brokerStatus, extensions: [{ module: "maintenance", emergencyStop: true }] } as any} refresh={async () => {}} />);
    fireEvent.click((await screen.findAllByRole("button", { name: "Review" }))[0]);
    expect((await screen.findByRole("button", { name: "Approve once" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/emergency stop is engaged, so nothing can be approved/)).toBeTruthy();
  });
});

describe("enrolling an agent", () => {
  it("saves the token to a file locally and shows only the command, never the token", async () => {
    const calls = mockApi({
      "GET /tokens": () => ({ tokens: [] }),
      "POST /agents": body => ({ enrolled: true, name: body.name, id: "0123456789ab", tokenFile: "C:\\PirateBrig\\mcp\\agents\\" + body.name + ".token", command: `"C:\\PirateBrig\\mcp\\piratebrig-mcp.exe" --agent ${body.name}` }),
      "POST /bootstrap/client": () => ({ registered: true }),
    });
    page(<ClientsPage state={{ ...fullState, mode: "local", clients: ["claude"] } as any} status={brokerStatus as any} />);
    expect((screen.getByRole("button", { name: "Enroll" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Agent name"), { target: { value: "Claude Code" } });
    expect((screen.getByLabelText("Agent name") as HTMLInputElement).value).toBe("claude-code");
    fireEvent.click(screen.getByRole("button", { name: "Enroll" }));
    expect(await screen.findByText("claude-code is enrolled")).toBeTruthy();
    expect(screen.getByLabelText("Claude Code command").textContent).toContain("--agent claude-code");
    expect(document.body.innerHTML).not.toContain("pbt_");
    fireEvent.click(screen.getByRole("button", { name: /Register with claude for me/ }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /bootstrap/client")).toBe(true));
    expect(calls.find(c => c.key === "POST /bootstrap/client")!.body).toEqual({ client: "claude", agent: "claude-code" });
  });

  it("on a server shows the token once, with where to put it", async () => {
    const token = "pbt_0123456789ab_" + "T".repeat(43);
    mockApi({ "GET /tokens": () => ({ tokens: [] }), "POST /agents": body => ({ enrolled: true, name: body.name, id: "0123456789ab", token }) });
    page(<ClientsPage state={{ ...fullState, mode: "server" } as any} status={brokerStatus as any} />);
    fireEvent.change(screen.getByLabelText("Agent name"), { target: { value: "piratebrig-agent" } });
    fireEvent.click(screen.getByRole("button", { name: "Enroll" }));
    expect(await screen.findByText(/only time the token is shown/)).toBeTruthy();
    expect(screen.getByLabelText("Token").textContent).toBe(token);
    expect(screen.getByText(/agents\/piratebrig-agent\.token/)).toBeTruthy();
  });

  it("in a container says where the token went and points at the setup page, without showing it or an SSH card", async () => {
    mockApi({ "GET /tokens": () => ({ tokens: [] }), "POST /agents": body => ({ enrolled: true, name: body.name, id: "0123456789ab", tokenFile: "/opt/piratebrig/mcp/agents/" + body.name + ".token" }) });
    const go = vi.fn();
    page(<ClientsPage state={{ ...fullState, mode: "container" } as any} status={brokerStatus as any} go={go} />);
    expect(screen.queryByText("Over SSH")).toBeNull();
    fireEvent.change(screen.getByLabelText("Agent name"), { target: { value: "claude-code" } });
    fireEvent.click(screen.getByRole("button", { name: "Enroll" }));
    expect(await screen.findByText("claude-code is enrolled")).toBeTruthy();
    expect(screen.getByText(/saved inside the container/)).toBeTruthy();
    expect(screen.getByText(/Docker access on this machine is full access/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Register with/ })).toBeNull();
    expect(document.body.innerHTML).not.toContain("pbt_");
    fireEvent.click(screen.getByRole("button", { name: "Show me the settings for my client" }));
    expect(go).toHaveBeenCalledWith("clients/connect");
  });
});

// ---------- Slack and Discord approvals (ADR 031) ----------

describe("approval channels", () => {
  const unset = [
    { kind: "slack", configured: false, enabled: false, approvers: [], maxRisk: "write", state: "off" },
    { kind: "discord", configured: false, enabled: false, approvers: [], maxRisk: "write", state: "off" },
  ];

  it("sends the tokens once with the people who may approve, then clears them from the page", async () => {
    const calls = mockApi({
      "GET /chat": () => ({ channels: unset }),
      "POST /chat/slack": () => ({ channel: { kind: "slack", configured: true } }),
    });
    page(<ChatChannelsPage />);
    expect(await screen.findAllByText("Not set up")).toHaveLength(2);
    const save = screen.getAllByRole("button", { name: "Save" })[0] as HTMLButtonElement;
    // Nothing can be saved without the tokens and a channel.
    expect(save.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Slack bot token"), { target: { value: "xoxb-0000000000-fake" } });
    fireEvent.change(screen.getByLabelText("Slack app-level token"), { target: { value: "xapp-1-FAKE-token" } });
    fireEvent.change(screen.getByLabelText("Slack channel"), { target: { value: "C0CHANNEL1" } });
    fireEvent.change(screen.getByLabelText("Slack approvers"), { target: { value: "U0APPROVER1\nU0APPROVER2, U0APPROVER3" } });
    fireEvent.click(screen.getAllByLabelText("Switched on")[0] ?? screen.getAllByRole("checkbox")[0]);
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(calls.some(c => c.key === "POST /chat/slack")).toBe(true));
    const sent = calls.find(c => c.key === "POST /chat/slack")!.body;
    expect(sent).toMatchObject({ channel: "C0CHANNEL1", botToken: "xoxb-0000000000-fake", appToken: "xapp-1-FAKE-token", approvers: ["U0APPROVER1", "U0APPROVER2", "U0APPROVER3"], maxRisk: "write" });
    await waitFor(() => expect((screen.getByLabelText("Slack bot token") as HTMLInputElement).value).toBe(""));
    expect((screen.getByLabelText("Slack app-level token") as HTMLInputElement).value).toBe("");
    // The token fields are password inputs, so the browser does not show or offer to remember them.
    expect((screen.getByLabelText("Slack bot token") as HTMLInputElement).type).toBe("password");
  });

  it("lets the owner raise what Discord may decide and switch on the lasting buttons, and Slack never offers them", async () => {
    const discord = { kind: "discord", configured: true, enabled: true, channel: "123456789012345678", approvers: ["987654321098765432"], maxRisk: "write", standing: false, hasBotToken: true, state: "connected" };
    const calls = mockApi({
      "GET /chat": () => ({ channels: [unset[0], discord] }),
      "POST /chat/discord": () => ({ channel: discord }),
    });
    page(<ChatChannelsPage />);
    const cap = (await screen.findByLabelText("Discord risk cap")) as HTMLSelectElement;
    expect(Array.from(cap.options).map(o => o.value)).toEqual(["read", "write", "destructive", "unbounded"]);
    // The lasting choices belong to Discord only.
    expect(screen.getAllByText(/Also offer the lasting choices/)).toHaveLength(1);
    fireEvent.change(cap, { target: { value: "unbounded" } });
    expect(screen.getByText(/text is sent to Discord/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText(/Also offer the lasting choices/));
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[1]);
    await waitFor(() => expect(calls.some(c => c.key === "POST /chat/discord")).toBe(true));
    expect(calls.find(c => c.key === "POST /chat/discord")!.body).toMatchObject({ maxRisk: "unbounded", standing: true, botToken: null });
  });

  it("shows the connection state, keeps stored tokens on edit, reports a failed test as a code and asks before removing", async () => {
    const slack = { kind: "slack", configured: true, enabled: true, channel: "C0CHANNEL1", approvers: ["U0APPROVER1"], maxRisk: "read", hasBotToken: true, hasAppToken: true, state: "failed", lastError: "invalid_auth" };
    const calls = mockApi({
      "GET /chat": () => ({ channels: [slack, unset[1]] }),
      "POST /chat/slack": () => ({ channel: slack }),
      "POST /chat/slack/test": () => ({ kind: "slack", ok: false, detail: "invalid_auth" }),
      "DELETE /chat/slack": () => ({ kind: "slack", removed: true }),
    });
    page(<ChatChannelsPage />);
    expect(await screen.findByText("Cannot connect (invalid_auth)")).toBeTruthy();
    expect((screen.getByLabelText("Slack risk cap") as HTMLSelectElement).value).toBe("read");
    expect((screen.getByLabelText("Slack approvers") as HTMLTextAreaElement).value).toBe("U0APPROVER1");

    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    await waitFor(() => expect(calls.some(c => c.key === "POST /chat/slack")).toBe(true));
    expect(calls.find(c => c.key === "POST /chat/slack")!.body).toMatchObject({ botToken: null, appToken: null, channel: "C0CHANNEL1" });

    fireEvent.click(screen.getAllByRole("button", { name: "Test" })[0]);
    expect(await screen.findByText(/The service answered: invalid_auth/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(calls.some(c => c.key === "DELETE /chat/slack")).toBe(false);
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(calls.some(c => c.key === "DELETE /chat/slack")).toBe(true));
  });
});

describe("connecting an AI client", () => {
  const route = (hash: string, state: any, status: any = brokerStatus) => {
    window.location.hash = hash;
    mockApi({
      "GET /auth/state": () => loggedIn, "GET /bootstrap/state": () => state, ...empty, "GET /status": () => status,
      "GET /gateway/connections": () => ({ connections: [] }), "GET /grants": () => ({ grants: [] }), "GET /approvals?state=pending": () => ({ approvals: [] }), "GET /tokens": () => ({ tokens: [] }),
    });
    return render(<App />);
  };

  it("opens from the AI clients page and shows a command for the installed adapter, with no token", async () => {
    route("#/clients", fullState);
    fireEvent.click(await screen.findByRole("button", { name: "Connect an AI client" }));
    const heading = await screen.findByRole("heading", { name: "Connect an AI client" });
    expect(heading).toBeTruthy();
    const command = screen.getByLabelText("Add it with the claude command").textContent!;
    expect(command).toContain("claude mcp add piratebrig --");
    expect(command).toContain("piratebrig-mcp.exe");
    expect(command).toContain("--agent claude-code");
    expect(document.body.textContent).not.toMatch(/pbt_/);
  });

  it("changes the snippet with the client and the route, and offers docker exec only in container mode", async () => {
    route("#/clients/connect", { ...fullState, mode: "container", adapterCommand: "/opt/piratebrig/mcp/piratebrig-mcp" });
    await screen.findByRole("heading", { name: "Connect an AI client" });
    expect(screen.queryByRole("tab", { name: "Local program" })).toBeNull();
    expect(screen.getByLabelText("Add it with the claude command").textContent).toContain("docker exec -i -u 10004 piratebrig");
    fireEvent.click(screen.getByRole("tab", { name: "VS Code" }));
    expect(JSON.parse(screen.getByLabelText("Add the server").textContent!).servers.piratebrig.type).toBe("stdio");
    fireEvent.click(screen.getByRole("tab", { name: "HTTPS gateway" }));
    expect(screen.getByLabelText("Add the server").textContent).toContain("${input:piratebrig-token}");
  });

  it("refuses to build a snippet from a bad agent name and says why", async () => {
    route("#/clients/connect", fullState);
    await screen.findByRole("heading", { name: "Connect an AI client" });
    fireEvent.change(screen.getByLabelText("Agent name"), { target: { value: "x; rm -rf /" } });
    expect(screen.getAllByText(/2 to 63 lower-case letters/).length).toBeGreaterThan(0);
    expect(screen.queryByLabelText("Add it with the claude command")).toBeNull();
  });

  it("is linked from the overview checklist", async () => {
    route("#/overview", fullState);
    fireEvent.click((await screen.findByText("Connect your AI client")).closest("li")!.querySelector("button")!);
    expect(window.location.hash).toBe("#/clients/connect");
  });
});
