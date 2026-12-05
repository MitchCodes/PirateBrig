// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState, type ReactNode } from "react";
import { ApprovalsPage, GatewayConnectionPage, NewGatewayConnectionPage } from "./App";
import { Disclosure, ListEditor, ToastHost, TriState, type TriMode } from "./ui";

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

const op = (name: string, title = name) => ({ name, title, description: "", risk: "read", readOnly: true, tool: "ssh_" + name });
const connectors = [{ type: "ssh", title: "SSH", description: "d", requiresSecret: true, remember: true, operations: [op("exec", "Run a command"), op("fs_read", "Look at files")] }];
const base = { "GET /connectors": () => ({ connectors }), "GET /gateway/connections": () => ({ connections: [] }) };
const stamp = "2026-12-03T00:00:00Z";
const stored = (id: string) => ({ id, type: "ssh", name: "Box", enabled: true, revision: 4, hasSecret: true, createdAt: stamp, updatedAt: stamp, grants: 0 });
const fingerprint = "SHA256:" + "F".repeat(43);

// ---------- the building blocks ----------

describe("TriState", () => {
  function Harness({ start = "off", disabled = false }: { start?: TriMode; disabled?: boolean }) {
    const [v, setV] = useState<TriMode>(start);
    return <><TriState label="Docker Read" value={v} onChange={setV} disabled={disabled} /><span data-testid="value">{v}</span></>;
  }

  it("is one radio group with one stop for the keyboard, and the arrows move and choose", () => {
    render(<Harness />);
    const group = screen.getByRole("radiogroup", { name: "Docker Read" });
    const radios = within(group).getAllByRole("radio");
    expect(radios.map(r => r.textContent)).toEqual(["Off", "Allow", "Review"]);
    expect(radios.map(r => r.getAttribute("aria-checked"))).toEqual(["true", "false", "false"]);
    expect(radios.map(r => r.tabIndex)).toEqual([0, -1, -1]);

    fireEvent.keyDown(radios[0], { key: "ArrowRight" });
    expect(screen.getByTestId("value").textContent).toBe("allow");
    expect(document.activeElement).toBe(radios[1]);
    fireEvent.keyDown(radios[1], { key: "ArrowDown" });
    expect(screen.getByTestId("value").textContent).toBe("review");
    fireEvent.keyDown(radios[2], { key: "ArrowRight" });
    expect(screen.getByTestId("value").textContent).toBe("off");
    fireEvent.keyDown(radios[0], { key: "ArrowLeft" });
    expect(screen.getByTestId("value").textContent).toBe("review");
    fireEvent.click(radios[1]);
    expect(screen.getByTestId("value").textContent).toBe("allow");
  });

  it("cannot be changed while disabled", () => {
    render(<Harness disabled />);
    const radios = screen.getAllByRole("radio") as HTMLButtonElement[];
    expect(radios.every(r => r.disabled)).toBe(true);
    fireEvent.click(radios[1]);
    expect(screen.getByTestId("value").textContent).toBe("off");
  });
});

describe("ListEditor and Disclosure", () => {
  it("adds, edits and removes values and shows a problem next to the value that has one", () => {
    const seen: string[][] = [];
    function Harness() {
      const [v, setV] = useState<string[]>(["web"]);
      return <ListEditor label="Containers" values={v} onChange={n => { seen.push(n); setV(n); }} check={x => (x === "bad" ? "no good" : null)} addLabel="Add container" />;
    }
    render(<Harness />);
    fireEvent.click(screen.getByRole("button", { name: /Add container/ }));
    fireEvent.change(screen.getByLabelText("Containers 2"), { target: { value: "bad" } });
    expect(screen.getByText("no good")).toBeTruthy();
    expect(screen.getByLabelText("Containers 2").getAttribute("aria-invalid")).toBe("true");
    fireEvent.click(screen.getByRole("button", { name: "Remove Containers 2" }));
    expect(screen.queryByText("no good")).toBeNull();
    expect(seen.at(-1)).toEqual(["web"]);
  });

  it("folds text away until it is opened", () => {
    render(<Disclosure summary="Read more"><p>Long text</p></Disclosure>);
    const details = screen.getByText("Read more").closest("details")!;
    expect(details.open).toBe(false);
  });
});

// ---------- the settings of a new connection ----------

async function openNewSsh() {
  page(<NewGatewayConnectionPage go={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: /^SSH/ }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Box" } });
  fireEvent.change(screen.getByLabelText("IP address"), { target: { value: "192.0.2.20" } });
  fireEvent.change(screen.getByLabelText("User on the host"), { target: { value: "brig" } });
  fireEvent.change(screen.getByLabelText("Host key fingerprint"), { target: { value: fingerprint } });
}
const sentOf = (calls: { key: string; body: any }[]) => calls.find(c => c.key === "POST /gateway/connections")!.body;

describe("a new SSH connection", () => {
  it("lets PirateBrig make the key by default: no private key is asked for or sent, and the request says so", async () => {
    const go = vi.fn();
    const calls = mockApi({ ...base, "POST /gateway/connections": () => ({ connection: { id: "box" } }) });
    page(<NewGatewayConnectionPage go={go} />);
    fireEvent.click(await screen.findByRole("button", { name: /^SSH/ }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Box" } });
    fireEvent.change(screen.getByLabelText("IP address"), { target: { value: "192.0.2.20" } });
    fireEvent.change(screen.getByLabelText("User on the host"), { target: { value: "brig" } });
    fireEvent.change(screen.getByLabelText("Host key fingerprint"), { target: { value: fingerprint } });
    expect(screen.queryByLabelText("Secret")).toBeNull();
    expect(screen.getByText(/never leaves it/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Create connection" }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("connections/box"));
    const sent = sentOf(calls);
    expect(sent.generateKey).toBe(true);
    expect("secret" in sent && sent.secret !== undefined).toBe(false);
    expect(sent.config).toEqual({ address: "192.0.2.20", port: 22, username: "brig", fingerprint, authentication: "key", allow: [], deny: [], acknowledgeRisky: false });
  });

  it("keeps the typed settings off and disabled until Strict mode is chosen, then sends exactly what was switched on", async () => {
    const calls = mockApi({ ...base, "POST /gateway/connections": () => ({ connection: { id: "box" } }) });
    await openNewSsh();
    const dockerRead = () => screen.getByRole("radiogroup", { name: "Docker Read" });
    expect(screen.getByText(/These need Strict mode and key sign-in/)).toBeTruthy();
    expect(within(dockerRead()).getAllByRole("radio").every(r => (r as HTMLButtonElement).disabled)).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Use Strict mode" }));
    expect((screen.getByLabelText("Mode") as HTMLSelectElement).value).toBe("strict");
    expect(screen.queryByText(/These need Strict mode/)).toBeNull();

    fireEvent.click(within(screen.getByRole("radiogroup", { name: "System resources Read" })).getByRole("radio", { name: "Allow" }));
    fireEvent.click(within(dockerRead()).getByRole("radio", { name: "Allow" }));
    fireEvent.click(within(screen.getByRole("radiogroup", { name: "Docker Update" })).getByRole("radio", { name: "Review" }));
    fireEvent.click(within(screen.getByRole("radiogroup", { name: "systemd Read" })).getByRole("radio", { name: "Allow" }));

    // Only certain containers: the list is required, a hex-only name is refused, and a good one is sent.
    fireEvent.click(screen.getByLabelText("Allow only certain containers"));
    const create = screen.getByRole("button", { name: "Create connection" }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: /Add container/ }));
    fireEvent.change(screen.getByLabelText("Containers 1"), { target: { value: "cafe" } });
    expect(screen.getByText(/not only hex digits/)).toBeTruthy();
    expect(create.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Containers 1"), { target: { value: "web" } });
    expect(create.disabled).toBe(false);

    fireEvent.click(create);
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections")).toBe(true));
    expect(sentOf(calls).config).toMatchObject({
      mode: "strict", resources: "allow", systemd: { read: "allow" }, docker: { read: "allow", update: "review", onlyContainers: true, containers: ["web"] },
    });
    expect(Object.keys(sentOf(calls).config)).not.toContain("kubernetes");
    expect(Object.keys(sentOf(calls).config)).not.toContain("files");
  });

  it("blocks Create when a typed setting is on but the sign-in is a password", async () => {
    mockApi(base);
    await openNewSsh();
    fireEvent.click(screen.getByRole("button", { name: "Use Strict mode" }));
    fireEvent.click(within(screen.getByRole("radiogroup", { name: "System resources Read" })).getByRole("radio", { name: "Allow" }));
    fireEvent.change(screen.getByLabelText("Sign in with"), { target: { value: "password" } });
    expect((screen.getByRole("button", { name: "Create connection" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getAllByText(/need key sign-in/).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: "Use key sign-in" }));
    expect((screen.getByRole("button", { name: "Create connection" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("edits file settings: a general row, specific paths with their own verbs, a never-touch list, and says why a path is wrong", async () => {
    const calls = mockApi({ ...base, "POST /gateway/connections": () => ({ connection: { id: "box" } }) });
    await openNewSsh();
    fireEvent.click(screen.getByRole("button", { name: "Use Strict mode" }));
    fireEvent.click(within(screen.getByRole("radiogroup", { name: "Files, everywhere Read" })).getByRole("radio", { name: "Allow" }));

    fireEvent.click(screen.getByRole("button", { name: /Add a path/ }));
    const path = screen.getByLabelText("Path 1");
    fireEvent.change(path, { target: { value: "../etc" } });
    expect(screen.getByText(/cannot climb out/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Create connection" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(path, { target: { value: "~/notes" } });
    fireEvent.click(within(screen.getByRole("radiogroup", { name: "Files, path 1 Write" })).getByRole("radio", { name: "Review" }));

    fireEvent.click(screen.getByRole("button", { name: /Add a never-touch path/ }));
    fireEvent.change(screen.getByLabelText("Never-touch path 1"), { target: { value: "~/private" } });
    expect(screen.getByText(/Never changed:/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Create connection" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections")).toBe(true));
    expect(sentOf(calls).config.files).toEqual({ general: { read: "allow" }, entries: [{ path: "~/notes", read: "allow", write: "review" }], deny: ["~/private"] });

    // Removing the path takes it out again.
    fireEvent.click(screen.getByRole("button", { name: "Remove path 1" }));
    expect(screen.queryByLabelText("Path 1")).toBeNull();
  });

  it("makes Allow everything a deliberate act: a typed confirmation, a plain warning, every other setting overridden, and the acknowledgement sent with it", async () => {
    const calls = mockApi({ ...base, "POST /gateway/connections": () => ({ connection: { id: "box" } }) });
    await openNewSsh();
    fireEvent.click(screen.getByRole("button", { name: "Use Strict mode" }));
    expect(screen.getByText(/most dangerous setting in PirateBrig/)).toBeTruthy();
    expect(screen.queryByText("Overridden by Allow everything")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /Turn on Allow everything/ }));
    const dialog = screen.getByRole("dialog", { name: "Allow everything on this machine?" });
    const confirm = within(dialog).getByRole("button", { name: "Allow everything" }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Confirmation"), { target: { value: "allow" } });
    expect(confirm.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Confirmation"), { target: { value: "allow everything" } });
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);

    expect(screen.getAllByText("Overridden by Allow everything").length).toBeGreaterThanOrEqual(5);
    expect(screen.getByText("Allow everything is ON")).toBeTruthy();
    expect(within(screen.getByRole("radiogroup", { name: "Docker Read" })).getAllByRole("radio").every(r => (r as HTMLButtonElement).disabled)).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Create connection" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections")).toBe(true));
    expect(sentOf(calls).config).toMatchObject({ mode: "strict", allowEverything: true, acknowledgeRisky: true });

    fireEvent.click(screen.getByRole("button", { name: "Turn it off" }));
    expect(screen.queryByText("Allow everything is ON")).toBeNull();
  });
});

// ---------- the connection's page ----------

const instructions = "PIRATEBRIG HOST SETUP for the connection \"Box\"\n\nHARD RULES. Read them before anything else.\n  1. Show the owner this whole plan and wait for their clear yes before you change anything on the machine.\n\nSTEP 1. Check the machine\n\n=== THE HELPER FILE /usr/local/sbin/piratebrig-exec  (sha256 abc, 10 bytes, version 2.1.0) ===\n#!/usr/bin/python3 -I\nprint('helper')\n=== END OF THE HELPER FILE ===\n";
const setup = {
  connection: { id: "box", name: "Box", revision: 4 }, account: "brig",
  helper: { path: "/usr/local/sbin/piratebrig-exec", version: "2.1.0", sha256: "a".repeat(64), bytes: 12345 },
  publicKey: { algorithm: "ecdsa-sha2-nistp256", authorizedKey: "ecdsa-sha2-nistp256 AAAAE2VjZHNh piratebrig-box", fingerprint: "SHA256:" + "K".repeat(43) },
  sudoers: { needed: true, commands: ["/usr/bin/docker ps"], file: "brig ALL=(root) NOPASSWD: /usr/bin/docker ps" },
  sshdDropIn: "Match User brig\n    ForceCommand /usr/local/sbin/piratebrig-exec", keyFile: "restrict ecdsa-sha2-nistp256 AAAAE2VjZHNh piratebrig-box\n", instructions,
};
const config = (mode: string, extra: object = {}) => ({ address: "192.0.2.20", port: 22, username: "brig", fingerprint, authentication: "key", mode, allow: [], deny: [], acknowledgeRisky: false, helper: "/usr/local/sbin/piratebrig-exec", ...extra });
const connectionRoutes = (mode: string, extra: object = {}) => ({
  ...base,
  "GET /gateway/connections/box": () => ({ connection: stored("box"), config: config(mode, extra) }),
  "GET /gateway/connections/box/ssh-setup": () => setup,
  "GET /grants?connectionId=box": () => ({ grants: [] }), "GET /principals": () => ({ principals: [] }),
});

describe("the Host setup tab", () => {
  it("gives the owner's own agent the whole text in one click, shows the public key, and shows nothing secret or file-shaped", async () => {
    const written: string[] = [];
    Object.defineProperty(navigator, "clipboard", { value: { writeText: async (t: string) => { written.push(t); } }, configurable: true });
    mockApi(connectionRoutes("strict"));
    page(<GatewayConnectionPage id="box" go={vi.fn()} />);
    expect(await screen.findByText(/Set up the host/)).toBeTruthy();
    fireEvent.click(await screen.findByRole("tab", { name: "Host setup" }));

    fireEvent.click(await screen.findByRole("button", { name: /Copy instructions for my agent/ }));
    await waitFor(() => expect(written).toEqual([instructions]));
    expect(await screen.findByText("Copied.")).toBeTruthy();

    // The steps can be read before they are given to anything, and are folded away until then.
    const readable = screen.getByLabelText("Instructions for the agent");
    expect(readable.textContent).toContain("HARD RULES");
    expect(readable.textContent).not.toContain("print('helper')");
    expect(readable.closest("details")!.open).toBe(false);

    expect(screen.getByLabelText("Public key").textContent).toBe("ecdsa-sha2-nistp256 AAAAE2VjZHNh piratebrig-box");
    expect(screen.getByText("SHA256:" + "K".repeat(43))).toBeTruthy();
    expect(screen.getByText(/never leaves the broker|only be used to check a signature/)).toBeTruthy();
    // The page says what it needs inline; it never points the owner at a file.
    expect(document.body.textContent).not.toMatch(/docs\/|\.md\b/);
    expect(document.body.textContent).not.toContain("PRIVATE KEY");
  });

  it("explains itself and asks nothing of the broker when the connection is not in Strict mode", async () => {
    const calls = mockApi(connectionRoutes("standard"));
    page(<GatewayConnectionPage id="box" go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("tab", { name: "Host setup" }));
    expect(await screen.findByText(/Host setup is for connections in Strict mode/)).toBeTruthy();
    expect(calls.some(c => c.key.endsWith("/ssh-setup"))).toBe(false);
  });

  it("replaces the key pair only after the connection's id is typed, and sends nothing else with the request", async () => {
    const calls = mockApi({ ...connectionRoutes("strict"), "POST /gateway/connections/box": () => ({ connection: { id: "box" }, publicKey: setup.publicKey }) });
    page(<GatewayConnectionPage id="box" go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("tab", { name: "Host setup" }));
    fireEvent.click(await screen.findByRole("button", { name: /Replace the key pair/ }));
    const dialog = screen.getByRole("dialog", { name: "Replace the key pair?" });
    const make = within(dialog).getByRole("button", { name: "Make a new key" }) as HTMLButtonElement;
    expect(make.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Confirmation"), { target: { value: "box" } });
    fireEvent.click(make);
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections/box")).toBe(true));
    expect(calls.find(c => c.key === "POST /gateway/connections/box")!.body).toEqual({ generateKey: true });
  });

  it("shows a test result in words, including a helper that is not the reviewed one", async () => {
    mockApi({ ...connectionRoutes("strict", { resources: "allow" }), "POST /gateway/connections/box/test": () => ({ ok: false, reachable: true, hostKey: "verified", authenticated: true, quoting: "exact", helperReviewed: "older", typedOperations: "not_ready", reason: "the helper on the host is older" }) });
    page(<GatewayConnectionPage id="box" go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("tab", { name: "Host setup" }));
    fireEvent.click(await screen.findByRole("button", { name: /Test now/ }));
    expect(await screen.findByText(/an older helper: install the one in the instructions/)).toBeTruthy();
    expect(screen.getByText(/not ready until the helper matches/)).toBeTruthy();
  });

  it("is a tab of SSH connections only", async () => {
    mockApi({ ...base, "GET /gateway/connections/gh": () => ({ connection: { ...stored("gh"), type: "github" }, config: {} }), "GET /connectors": () => ({ connectors: [...connectors, { type: "github", title: "GitHub", description: "d", requiresSecret: true, remember: true, operations: [op("read")] }] }) });
    page(<GatewayConnectionPage id="gh" go={vi.fn()} />);
    await screen.findByRole("tab", { name: "Overview" });
    expect(screen.queryByRole("tab", { name: "Host setup" })).toBeNull();
  });
});

describe("saving the settings of an existing connection", () => {
  it("keeps what is stored, sends the typed settings, and tells the owner a save cancels waiting approvals", async () => {
    const calls = mockApi({ ...connectionRoutes("strict", { resources: "allow", docker: { read: "allow", onlyContainers: true, containers: ["web"] } }), "POST /gateway/connections/box": () => ({ connection: { id: "box" } }) });
    page(<GatewayConnectionPage id="box" go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("tab", { name: "Settings" }));
    expect((screen.getByLabelText("Containers 1") as HTMLInputElement).value).toBe("web");
    expect(screen.getByText(/any approval that was waiting for the earlier version is cancelled/)).toBeTruthy();
    fireEvent.click(within(screen.getByRole("radiogroup", { name: "Docker Delete" })).getByRole("radio", { name: "Review" }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some(c => c.key === "POST /gateway/connections/box")).toBe(true));
    const sent = calls.find(c => c.key === "POST /gateway/connections/box")!.body;
    expect(sent.config).toMatchObject({ mode: "strict", resources: "allow", docker: { read: "allow", delete: "review", onlyContainers: true, containers: ["web"] } });
    expect(sent.generateKey).toBeUndefined();
  });
});

describe("the rule tester and approvals for typed actions", () => {
  it("takes JSON for a typed action, words only for a command, and explains a Review verdict", async () => {
    const calls = mockApi({ ...connectionRoutes("strict", { resources: "allow" }), "POST /gateway/connections/box/check": () => ({ verdict: "review", summary: "read ~/notes on Box", underAllowAll: "listed" }) });
    page(<GatewayConnectionPage id="box" go={vi.fn()} />);
    fireEvent.click(await screen.findByRole("tab", { name: "Rule tester" }));
    expect(await screen.findByLabelText("Command words")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Operation"), { target: { value: "fs_read" } });
    expect(screen.queryByLabelText("Command words")).toBeNull();
    fireEvent.change(screen.getByLabelText("Arguments"), { target: { value: "{\"action\":\"read\",\"path\":\"~/notes\"}" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("A person decides every time")).toBeTruthy();
    expect(screen.getByText(/even an agent with an unrestricted grant waits for a person/)).toBeTruthy();
    expect(calls.find(c => c.key === "POST /gateway/connections/box/check")!.body).toEqual({ operation: "fs_read", arguments: { action: "read", path: "~/notes" } });
  });

  const row = { id: "ap_9", principalId: "claude-code", connectionId: "box", operation: "fs_read", digest: "sha256:" + "ab".repeat(32), summary: "read ~/notes on Box", reason: "need it", risk: 0, state: "pending", expiresAt: new Date(Date.now() + 600000).toISOString() };
  it("offers a request set to Review as approve-once or deny, with nothing to remember or allow for hours", async () => {
    mockApi({
      "GET /plans": () => ({ plans: [] }), "GET /operations": () => ({ operations: [] }), "GET /windows": () => ({ windows: [] }),
      "GET /approvals?state=pending": () => ({ approvals: [row] }),
      "GET /approvals/ap_9": () => ({ approval: row, arguments: { action: "read", path: "~/notes" }, remember: false, pattern: false, review: true, digestRequired: false }),
    });
    page(<ApprovalsPage status={{ extensions: [] } as any} refresh={async () => {}} />);
    fireEvent.click((await screen.findAllByRole("button", { name: "Review" }))[0]);
    expect(await screen.findByText(/This connection's settings say a person decides every request/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Approve once" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Deny" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Always allow exactly this" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Allow this agent anything on this connection/ })).toBeNull();
  });
});
