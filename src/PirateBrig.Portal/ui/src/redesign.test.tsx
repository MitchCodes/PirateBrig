// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { App } from "./App";
import { ThemePicker, applyTheme, readTheme } from "./theme";
import { Confirm, Field, Tabs, ToastHost, useRoute, useUnsavedChanges } from "./ui";
import { TestResults } from "./testResults";
import { NewGatewayConnectionPage, GatewayConnectionsPage } from "./pages/gateway";
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); localStorage.clear(); window.location.hash = ""; });

it("defaults to dark and saves only the appearance preference", () => {
  expect(readTheme()).toBe("dark");
  render(<ThemePicker />);
  fireEvent.change(screen.getByLabelText("Appearance"), { target: { value: "light" } });
  expect(document.documentElement.dataset.theme).toBe("light");
  expect(localStorage.length).toBe(1);
  expect(readTheme()).toBe("light");
  vi.stubGlobal("matchMedia", () => ({ matches: true }));
  applyTheme("system"); expect(document.documentElement.dataset.theme).toBe("dark");
});
it("associates field errors with the input", () => {
  render(<Field label="Host" error="Enter an address"><input aria-label="Host" /></Field>);
  const input = screen.getByLabelText("Host");
  expect(input.getAttribute("aria-invalid")).toBe("true");
  expect(document.getElementById(input.getAttribute("aria-describedby")!)?.textContent).toBe("Enter an address");
});
it("keeps unreported test checks neutral and surfaces the broker reason", () => {
  render(<TestResults ssh result={{ ok: false, hostKey: "verified", reason: "Synthetic shell response failure" }} />);
  expect(screen.getByText("Synthetic shell response failure")).toBeTruthy();
  expect(screen.getByText("Authentication").closest("li")?.className).toBe("");
  expect(screen.getByText("Host key").closest("li")?.className).toBe("done");
  expect(screen.getAllByText("Not reported by this test").length).toBeGreaterThan(0);
});
it("wraps tab focus and selection using the keyboard", () => {
  function Test() { const [tab, setTab] = useState("One"); return <Tabs tabs={["One", "Two"]} value={tab} onChange={setTab} />; }
  render(<Test />);
  fireEvent.keyDown(screen.getByRole("tab", { name: "One" }), { key: "ArrowLeft" });
  expect(document.activeElement).toBe(screen.getByRole("tab", { name: "Two" }));
  expect(document.activeElement?.getAttribute("aria-selected")).toBe("true");
});
it("contains dialog focus, requires exact confirmation, and restores its trigger", () => {
  function Test() { const [open, setOpen] = useState(false); return <><button onClick={() => setOpen(true)}>Remove</button>{open && <Confirm title="Remove connection" confirmLabel="Delete" match="example" onConfirm={() => setOpen(false)} onCancel={() => setOpen(false)}>Cannot be undone.</Confirm>}</>; }
  render(<Test />); const trigger = screen.getByRole("button", { name: "Remove" }); trigger.focus(); fireEvent.click(trigger);
  const confirm = screen.getByRole("button", { name: "Delete" }) as HTMLButtonElement;
  expect(confirm.disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("Confirmation"), { target: { value: "example" } });
  confirm.focus(); fireEvent.keyDown(confirm, { key: "Tab" });
  expect(document.activeElement).toBe(screen.getByLabelText("Confirmation"));
  fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" }); expect(document.activeElement).toBe(trigger);
});
it("rejects hash navigation while an unsaved form is kept, then allows a discard", async () => {
  function Test() { const [route, go] = useRoute(); useUnsavedChanges(true); return <><p>{route[0] || "overview"}</p><button onClick={() => go("audit")}>Navigate</button></>; }
  const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
  render(<Test />); fireEvent.click(screen.getByText("Navigate"));
  await waitFor(() => expect(ask).toHaveBeenCalled()); expect(screen.getByText("overview")).toBeTruthy();
  ask.mockReturnValue(true); fireEvent.click(screen.getByText("Navigate")); await screen.findByText("audit");
});
function fixture() {
  const calls: string[] = [];
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    calls.push(`${init?.method} ${url}`);
    const data = url === "/api/connectors" ? { connectors: [{ type: "ssh", title: "SSH", description: "Synthetic host", operations: [], requiresSecret: true }] } : { connections: [{ id: "alpha", name: "Alpha host", type: "ssh", enabled: false, grants: 0 }, { id: "beta", name: "Beta data", type: "directory", enabled: true, grants: 1 }] };
    return new Response(JSON.stringify(data));
  }); return calls;
}
it("keeps wizard secrets in memory across stages and never enables during setup", async () => {
  const calls = fixture(); render(<ToastHost><NewGatewayConnectionPage go={vi.fn()} /></ToastHost>);
  fireEvent.click(await screen.findByRole("button", { name: /^SSH/ }));
  expect(screen.queryByRole("button", { name: "Create connection" })).toBeNull();
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Example" } });
  fireEvent.change(screen.getByLabelText("IP address"), { target: { value: "192.0.2.20" } });
  fireEvent.change(screen.getByLabelText("User on the host"), { target: { value: "brig" } });
  fireEvent.change(screen.getByLabelText("Host key fingerprint"), { target: { value: "SHA256:" + "F".repeat(43) } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.click(screen.getByLabelText("I have a private key to paste."));
  fireEvent.change(screen.getByLabelText("Secret"), { target: { value: "synthetic-only" } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(screen.getByRole("heading", { name: "Review connection" })).toBeTruthy();
  expect(localStorage.length).toBe(0);
  expect(calls.some(c => c.startsWith("POST"))).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  expect((screen.getByLabelText("Secret") as HTMLTextAreaElement).value).toBe("synthetic-only");
});
it("filters connections by name and enabled state without inventing test health", async () => {
  fixture(); render(<ToastHost><GatewayConnectionsPage go={vi.fn()} /></ToastHost>);
  await screen.findByRole("link", { name: "Alpha host" });
  fireEvent.change(screen.getByLabelText("State"), { target: { value: "on" } });
  expect(screen.queryByRole("link", { name: "Alpha host" })).toBeNull();
  expect(screen.getByRole("link", { name: "Beta data" })).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Find a connection"), { target: { value: "unknown" } });
  expect(screen.getByText("No matching connections")).toBeTruthy();
});

it("shows a retryable initial failure instead of an endless loading screen", async () => {
  let failed = true;
  vi.stubGlobal("fetch", async (url: string) => {
    if (failed) return new Response(JSON.stringify({ error: { code: "unreachable", message: "Synthetic outage" } }), { status: 503 });
    return new Response(JSON.stringify(url === "/api/auth/state" ? { brokerReachable: true, initialized: true, authenticated: false, retryAfterSeconds: 0 } : { configured: true, mode: "container" }));
  });
  render(<App />);
  await screen.findByText("Unable to load PirateBrig");
  failed = false;
  fireEvent.click(screen.getByRole("button", { name: "Try again" }));
  await screen.findByRole("heading", { name: "Log in" });
});
