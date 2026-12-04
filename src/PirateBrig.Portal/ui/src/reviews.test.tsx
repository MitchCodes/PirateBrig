// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, act } from "@testing-library/react";
import { ToastHost } from "./ui";
import { REVIEW_POLL_SECONDS, useReviewWatcher } from "./reviews";
import { OverviewPage } from "./pages/overview";

const request = (id: string, over: object = {}) => ({ id, principalId: "claude-code", connectionId: "box", operation: "exec", digest: "sha256:x", summary: "run on Box: uptime", reason: "", risk: 1, state: "pending", createdAt: "", expiresAt: new Date(Date.now() + 600000).toISOString(), ...over });

/** Answers the two lists the watcher reads from what the test sets. */
function serve(state: { requests: any[]; plans: any[]; fail?: boolean }, extra: Record<string, () => unknown> = {}) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const key = `${init?.method ?? "GET"} ${url.replace("/api", "")}`;
    calls.push(key);
    const routes: Record<string, () => unknown> = {
      "GET /approvals?state=pending": () => ({ approvals: state.requests }),
      "GET /plans": () => ({ plans: state.plans }),
      ...extra,
    };
    const data: any = state.fail && key in routes ? { __status: 500, error: { code: "internal", message: "no" } } : (routes[key]?.() ?? {});
    const status = data?.__status ?? 200;
    return { ok: status < 400, status, text: async () => JSON.stringify(data) } as Response;
  }));
  return calls;
}

function Watch({ open }: { open: () => void }) {
  const r = useReviewWatcher(true, open);
  return <p data-testid="state">{r.count}/{r.tick}</p>;
}
const poll = () => act(async () => { await vi.advanceTimersByTimeAsync(REVIEW_POLL_SECONDS * 1000); });

beforeEach(() => { vi.useFakeTimers({ shouldAdvanceTime: true }); });
afterEach(() => { cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("the review watcher", () => {
  it("stays quiet about what was already waiting, then announces a new request with a button to open it", async () => {
    const state = { requests: [request("ap_old")], plans: [] as any[] };
    serve(state);
    const open = vi.fn();
    render(<ToastHost><Watch open={open} /></ToastHost>);
    await waitFor(() => expect(screen.getByTestId("state").textContent).toBe("1/0"));
    await poll();
    expect(screen.queryByRole("status")).toBeNull(); // nothing new

    state.requests = [request("ap_old"), request("ap_new", { summary: "run on Box: systemctl restart nginx" })];
    await poll();
    const toast = await screen.findByRole("status");
    expect(toast.textContent).toContain("New request to review");
    expect(toast.textContent).toContain("claude-code wants to run on Box: systemctl restart nginx");
    expect(screen.getByTestId("state").textContent).toBe("2/1"); // the count and the "reload your lists" signal moved

    fireEvent.click(screen.getByRole("button", { name: "Review" }));
    expect(open).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("status")).toBeNull();

    // The same request is not announced again.
    await poll();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("counts waiting plans too, and signals a change when a request is decided somewhere else", async () => {
    const state = { requests: [request("ap_1")], plans: [{ id: "pl_1", action: "container.restart", resourceId: "web", state: "awaiting_approval" }, { id: "pl_0", state: "consumed" }] };
    serve(state);
    render(<ToastHost><Watch open={() => {}} /></ToastHost>);
    await waitFor(() => expect(screen.getByTestId("state").textContent).toBe("2/0"));
    state.requests = [];
    await poll();
    expect(screen.getByTestId("state").textContent).toBe("1/1");
    expect(screen.queryByRole("status")).toBeNull(); // a request going away is not announced
    state.plans = [...state.plans, { id: "pl_2", action: "container.stop", resourceId: "db", state: "awaiting_approval" }, { id: "pl_3", action: "container.stop", resourceId: "cache", state: "awaiting_approval" }];
    await poll();
    expect((await screen.findByRole("status")).textContent).toContain("2 new requests to review");
  });

  it("ignores a failed look instead of treating it as nothing waiting", async () => {
    const state: { requests: any[]; plans: any[]; fail?: boolean } = { requests: [request("ap_1")], plans: [] };
    serve(state);
    render(<ToastHost><Watch open={() => {}} /></ToastHost>);
    await waitFor(() => expect(screen.getByTestId("state").textContent).toBe("1/0"));
    state.fail = true;
    await poll();
    expect(screen.getByTestId("state").textContent).toBe("1/0");
    state.fail = false;
    await poll();
    expect(screen.getByTestId("state").textContent).toBe("1/0"); // still the same request: no announcement
    expect(screen.queryByRole("status")).toBeNull();
  });
});

describe("the overview", () => {
  it("loads the waiting requests again when the watcher says something changed", async () => {
    const state = { requests: [] as any[], plans: [] as any[] };
    const calls = serve(state, { "GET /gateway/connections": () => ({ connections: [] }), "GET /grants": () => ({ grants: [] }), "GET /tokens": () => ({ tokens: [] }), "GET /principals": () => ({ principals: [] }), "GET /audit": () => ({ events: [] }), "GET /inventory": () => ({ document: { resources: [], trustProfiles: [] } }) });
    const { rerender } = render(<ToastHost><OverviewPage go={() => {}} status={null} reviewTick={0} /></ToastHost>);
    await waitFor(() => expect(screen.getByText("nothing waiting")).toBeTruthy());
    const before = calls.filter(c => c === "GET /approvals?state=pending").length;

    state.requests = [request("ap_1")];
    rerender(<ToastHost><OverviewPage go={() => {}} status={null} reviewTick={1} /></ToastHost>);
    expect(await screen.findByText("requests need your decision")).toBeTruthy();
    expect(calls.filter(c => c === "GET /approvals?state=pending").length).toBeGreaterThan(before);
  });
});
