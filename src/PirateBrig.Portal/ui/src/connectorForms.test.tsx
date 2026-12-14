// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { GatewayConnectionPage, NewGatewayConnectionPage } from "./App";
import { OAuthCallbackPage } from "./pages/gateway";
import { ToastHost } from "./ui";
import { browser } from "./api";

function mockApi(routes: Record<string, (body: any) => unknown>) {
  const calls: { key: string; body: any }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${url.replace("/api", "")}`;
    const body = init?.body ? JSON.parse(init.body as string) : undefined;
    calls.push({ key, body });
    const data: any = routes[key] ? routes[key](body) : {};
    const status = data?.__status ?? 200;
    return { ok: status < 400, status, text: async () => JSON.stringify(data) } as Response;
  }));
  return calls;
}
const page = (node: ReactNode) => render(<ToastHost>{node}</ToastHost>);
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.location.hash = ""; });

const op = (name: string) => ({ name, title: name, description: "", risk: "read", readOnly: true, tool: "x_" + name });
const connectors = [
  { type: "ssh", title: "SSH", description: "d", requiresSecret: true, remember: true, operations: [op("exec")] },
  { type: "github", title: "GitHub", description: "d", requiresSecret: true, remember: true, operations: [op("read")] },
  { type: "kubernetes", title: "Kubernetes", description: "d", requiresSecret: true, remember: true, operations: [op("get")] },
  { type: "docker", title: "Docker", description: "d", requiresSecret: false, acceptsSecret: true, remember: true, operations: [op("list")] },
  { type: "gmail", title: "Gmail", description: "d", requiresSecret: true, oauth: true, remember: true, operations: [op("search")] },
  { type: "directory", title: "Directory", description: "d", requiresSecret: false, remember: true, operations: [op("list")] },
];
const base = { "GET /connectors": () => ({ connectors }), "GET /gateway/connections": () => ({ connections: [] }) };
const stamp = "2026-12-03T00:00:00Z";
const stored = (id: string, type: string, extra: object = {}) => ({ id, type, name: id, enabled: false, revision: 2, hasSecret: true, createdAt: stamp, updatedAt: stamp, grants: 0, ...extra });

describe("a connection set up with a form", () => {
  it("builds the configuration from fields, blocks Create until the token is entered, and sends the secret once", async () => {
    const go = vi.fn();
    const calls = mockApi({ ...base, "POST /gateway/connections": () => ({ connection: { id: "my-github" } }) });
    page(<NewGatewayConnectionPage go={go} />);
    fireEvent.click(await screen.findByRole("button", { name: /^GitHub/ }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "My GitHub" } });
    const create = screen.getByRole("button", { name: "Create connection" }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    expect(screen.getByText("Access token is needed")).toBeTruthy();
    expect(screen.queryByLabelText("Configuration")).toBeNull();

    fireEvent.change(screen.getByLabelText("Allowed repositories"), { target: { value: "me/app\nme/*" } });
    fireEvent.change(screen.getByLabelText("Protected branches"), { target: { value: "main" } });
    fireEvent.change(screen.getByLabelText("Access token"), { target: { value: "github_pat_synthetic" } });
    expect(create.disabled).toBe(false);
    expect(screen.getByLabelText("Configuration preview").textContent).not.toContain("synthetic");

    fireEvent.click(create);
    await waitFor(() => expect(go).toHaveBeenCalledWith("connections/my-github"));
    const sent = calls.find(c => c.key === "POST /gateway/connections")!.body;
    expect(sent).toEqual({ id: "my-github", type: "github", name: "My GitHub", config: { allowRepos: ["me/app", "me/*"], protectedBranches: ["main"] }, secret: "github_pat_synthetic" });
    expect(document.body.innerHTML).not.toContain("synthetic");
  });

  it("sends a multi-part secret as JSON built from its fields", async () => {
    const calls = mockApi({ ...base, "POST /gateway/connections": () => ({ connection: { id: "k8s" } }) });
    page(<NewGatewayConnectionPage go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Kubernetes/ }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "k8s" } });
    fireEvent.change(screen.getByLabelText("API server"), { target: { value: "https://cluster.example.test:6443" } });
    fireEvent.click(screen.getByLabelText("Deployments"));
    fireEvent.change(screen.getByLabelText("Service-account token"), { target: { value: "tok-synthetic" } });
    fireEvent.click(screen.getByRole("button", { name: "Create connection" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections")).toBe(true));
    const sent = calls.find(c => c.key === "POST /gateway/connections")!.body;
    expect(JSON.parse(sent.secret)).toEqual({ token: "tok-synthetic" });
    expect(sent.config).toMatchObject({ server: "https://cluster.example.test:6443", allowKinds: ["pods", "deployments", "services", "configmaps", "events"].filter(k => k !== "deployments") });
  });

  it("starts a Gmail connection with the client id and secret, and says sign-in comes next", async () => {
    const calls = mockApi({ ...base, "POST /gateway/connections": () => ({ connection: { id: "mail" } }) });
    page(<NewGatewayConnectionPage go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Gmail/ }));
    expect(screen.getByText(/sign in with Google on the connection's page/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "mail" } });
    fireEvent.click(screen.getByLabelText("Send mail"));
    fireEvent.change(screen.getByLabelText("OAuth client ID"), { target: { value: "id.apps.example" } });
    fireEvent.change(screen.getByLabelText("OAuth client secret"), { target: { value: "cs-synthetic" } });
    fireEvent.click(screen.getByRole("button", { name: "Create connection" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections")).toBe(true));
    const sent = calls.find(c => c.key === "POST /gateway/connections")!.body;
    expect(sent.config).toEqual({ permissions: ["read", "send"] });
    expect(JSON.parse(sent.secret)).toEqual({ clientId: "id.apps.example", clientSecret: "cs-synthetic" });
  });

  it("refuses a half-filled Docker TLS bundle before anything is sent", async () => {
    mockApi(base);
    page(<NewGatewayConnectionPage go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: /^Docker/ }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "dock" } });
    fireEvent.change(screen.getByLabelText("Engine address"), { target: { value: "tcp://h:2376" } });
    const create = screen.getByRole("button", { name: "Create connection" }) as HTMLButtonElement;
    expect(create.disabled).toBe(false);
    fireEvent.change(screen.getByLabelText("CA certificate"), { target: { value: "pem" } });
    expect(create.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Client certificate"), { target: { value: "pem" } });
    fireEvent.change(screen.getByLabelText("Client key"), { target: { value: "pem" } });
    expect(create.disabled).toBe(false);
  });

  it("shows a stored configuration in the form, keeps what it has no field for, and keeps the stored secret when none is typed", async () => {
    const calls = mockApi({
      ...base,
      "GET /gateway/connections/dock": () => ({ connection: stored("dock", "docker"), config: { endpoint: "unix:///var/run/docker.sock", allowImages: ["nginx:*"], mounts: [{ path: "/srv/data", writable: true }], laterSetting: 7 } }),
      "POST /gateway/connections/dock": () => ({ connection: { id: "dock" } }),
    });
    page(<GatewayConnectionPage id="dock" go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect((screen.getByLabelText("Engine address") as HTMLInputElement).value).toBe("unix:///var/run/docker.sock");
    expect((screen.getByLabelText("Images that may be run") as HTMLTextAreaElement).value).toBe("nginx:*");
    expect((screen.getByLabelText("Folders a container may mount") as HTMLTextAreaElement).value).toBe("/srv/data rw");
    fireEvent.change(screen.getByLabelText("Images that may be run"), { target: { value: "nginx:*\nredis:*" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections/dock")).toBe(true));
    const sent = calls.find(c => c.key === "POST /gateway/connections/dock")!.body;
    expect(sent.config).toEqual({ endpoint: "unix:///var/run/docker.sock", allowImages: ["nginx:*", "redis:*"], mounts: [{ path: "/srv/data", writable: true }], laterSetting: 7, tls: false, allowPublicPorts: false, acknowledgeRisky: false });
    expect("secret" in sent).toBe(false);
  });

  it("lets an existing connection be saved without re-entering its secret, and replaces it when one is typed", async () => {
    const calls = mockApi({
      ...base,
      "GET /gateway/connections/gh": () => ({ connection: stored("gh", "github"), config: { allowRepos: ["me/app"] } }),
      "POST /gateway/connections/gh": () => ({ connection: { id: "gh" } }),
    });
    page(<GatewayConnectionPage id="gh" go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    const save = screen.getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(false);
    expect(screen.getByText(/Leave empty to keep the stored one/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Access token"), { target: { value: "github_pat_new_synthetic" } });
    fireEvent.click(save);
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections/gh")).toBe(true));
    expect(calls.find(c => c.key === "POST /gateway/connections/gh")!.body.secret).toBe("github_pat_new_synthetic");
    await waitFor(() => expect(document.body.innerHTML).not.toContain("new_synthetic"));
  });

  it("offers the reviewed helper for SSH, as a choice, and asks for the helper path only then", async () => {
    mockApi(base);
    page(<NewGatewayConnectionPage go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: /^SSH/ }));
    fireEvent.click(screen.getByLabelText("Show all settings"));
    expect(screen.queryByLabelText("Helper path on the host")).toBeNull();
    const group = screen.getByRole("radiogroup", { name: "How will PirateBrig reach this host?" });
    expect(within(group).getByRole("radio", { name: /Login shell/ })).toHaveProperty("checked", true);
    fireEvent.click(within(group).getByRole("radio", { name: /Reviewed helper \(recommended\)/ }));
    expect((screen.getByLabelText("Helper path on the host") as HTMLInputElement).value).toBe("/usr/local/sbin/piratebrig-exec");
    expect(screen.getByText(/A host without the helper refuses every command/)).toBeTruthy();
  });
});

describe("signing in with Google", () => {
  const gmail = () => ({ connection: stored("mail", "gmail"), config: { permissions: ["read"] } });

  it("offers the sign-in on a Gmail connection, shows the redirect address to register, and goes where the broker says", async () => {
    const goTo = vi.spyOn(browser, "goTo").mockImplementation(() => {});
    const calls = mockApi({ ...base, "GET /gateway/connections/mail": gmail, "POST /oauth/start": () => ({ url: "https://accounts.example.test/consent?state=abc" }) });
    page(<GatewayConnectionPage id="mail" go={vi.fn()} />);
    expect(await screen.findByText(/\/oauth\/callback/)).toBeTruthy();
    expect(screen.getByText(/^http:\/\/127\.0\.0\.1:\d*\/oauth\/callback$|http:\/\/127\.0\.0\.1:\/oauth\/callback/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Sign in with Google" }));
    await waitFor(() => expect(goTo).toHaveBeenCalledWith("https://accounts.example.test/consent?state=abc"));
    expect(calls.find(c => c.key === "POST /oauth/start")!.body).toEqual({ id: "mail" });
  });

  it("does not offer it on a connection that is not a Google one", async () => {
    mockApi({ ...base, "GET /gateway/connections/gh": () => ({ connection: stored("gh", "github"), config: {} }) });
    page(<GatewayConnectionPage id="gh" go={vi.fn()} />);
    await screen.findByText("Facts");
    expect(screen.queryByRole("button", { name: "Sign in with Google" })).toBeNull();
  });

  it("finishes the sign-in once with the state and code, then opens the connection", async () => {
    const go = vi.fn();
    const done = vi.fn();
    const calls = mockApi({ "POST /oauth/complete": () => ({ id: "mail", authorized: true, scope: "gmail.readonly" }) });
    page(<OAuthCallbackPage params={{ state: "s-1", code: "c-1", error: "" }} go={go} done={done} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("connections/mail"));
    expect(done).toHaveBeenCalled();
    expect(calls.filter(c => c.key === "POST /oauth/complete")).toEqual([{ key: "POST /oauth/complete", body: { state: "s-1", code: "c-1" } }]);
  });

  it("sends nothing when Google refused or the address carries no code, and says why", async () => {
    const calls = mockApi({});
    page(<OAuthCallbackPage params={{ state: "s", code: "", error: "access_denied" }} go={vi.fn()} done={vi.fn()} />);
    expect(await screen.findByText(/Google refused: access_denied/)).toBeTruthy();
    cleanup();
    page(<OAuthCallbackPage params={{ state: "", code: "", error: "" }} go={vi.fn()} done={vi.fn()} />);
    expect(await screen.findByText(/carries no sign-in/)).toBeTruthy();
    expect(calls).toEqual([]);
  });

  it("shows the broker's reason when the sign-in cannot be completed", async () => {
    mockApi({ "POST /oauth/complete": () => ({ __status: 400, error: { code: "invalid_argument", message: "The sign-in expired." } }) });
    page(<OAuthCallbackPage params={{ state: "s", code: "c", error: "" }} go={vi.fn()} done={vi.fn()} />);
    expect(await screen.findByText(/The sign-in expired\./)).toBeTruthy();
  });
});
