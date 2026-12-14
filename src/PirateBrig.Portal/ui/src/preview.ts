// Development-only synthetic transport. Never delegates to the real network.
import { FORMS } from "./forms";
export function installPreview() {
  const params = new URLSearchParams(location.search);
  const scenario = params.get("preview");
  const stamp = "2026-12-14T06:00:00Z";
  const connections = [
    { id: "build-host", name: "Build host", type: "ssh", enabled: false, grants: 0 },
    { id: "team-docs", name: "Team documents", type: "directory", enabled: true, grants: 2 },
    { id: "staging-cluster", name: "Staging cluster", type: "kubernetes", enabled: true, grants: 1 },
  ].map(c => ({ ...c, revision: 2, hasSecret: c.type !== "directory", createdAt: stamp, updatedAt: stamp }));
  const connectors = ["ssh", "demo", ...Object.keys(FORMS)].filter((v,i,a) => a.indexOf(v) === i).map(type => ({ type, title: type === "ssh" ? "SSH" : type.charAt(0).toUpperCase() + type.slice(1), description: type === "ssh" ? "Connect a host through its reviewed helper or login shell." : "Configure access and permissions for " + type + ".", requiresSecret: type === "ssh", operations: [{ name: "read", title: "Read", risk: "read", readOnly: true, description: "Read permitted resources", tool: type + "_read" }] }));
  let loggedIn = scenario !== "login";
  const approval = { id: "preview-request", principalId: "review-agent", connectionId: "build-host", operation: "exec", summary: "Read service status", reason: "Investigate a synthetic service report", risk: 0, digest: "synthetic-digest-for-preview-only", expiresAt: "2099-01-01T00:00:00Z", state: "pending" };
  const routes: Record<string, unknown> = {
    "/bootstrap/state": { configured: true, mode: "container", platform: "linux", brokerInstalled: true, adapterInstalled: true },
    "/status": { ready: true, isolation: "separated", platform: "linux", credentialBackend: "aes-gcm-key-file", gateway: "enabled", providers: [], inventoryRevision: 1, enabledPhase: 1 },
    "/connectors": { connectors },
    "/inventory": { document: { resources: [], trustProfiles: [] } },
    "/grants": { grants: [] }, "/principals": { principals: [{ id: "review-agent", status: "active" }] },
    "/tokens": { tokens: [{ id: "preview-token-id", principalId: "review-agent", label: "Development client", createdAt: stamp }] },
    "/approvals?state=pending": { approvals: scenario === "empty" ? [] : [approval] },
    "/approvals/preview-request": { approval, arguments: { argv: ["systemctl", "status", "example.service"] }, remember: false, digestRequired: false, review: true },
    "/plans": { plans: [] }, "/operations": { operations: [] }, "/windows": { windows: [] },
    "/audit": { events: [{ seq: 1, timestamp: stamp, record: { channel: "agent", tool: "directory_list", principalId: "review-agent", authorization: "allowed", outcome: "success", resourceId: "team-docs" } }] },
    "/settings": { values: { maxGlobalReads: 8, auditRetentionDays: 30 }, limits: { maxGlobalReads: { min: 1, max: 64 }, auditRetentionDays: { min: 1, max: 365 } }, restartRequired: false },
    "/credentials": { credentials: [] }, "/policy": { rules: [] }, "/chat": { channels: [] },
    "/schedules": { schedules: [] }, "/reports": { findings: [] },
  };
  window.fetch = async (input, init) => {
    const url = String(input);
    const path = url.replace(/^\/api/, "");
    const reply = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
    if (!url.startsWith("/api/")) return reply({ error: { code: "preview", message: "Network disabled in preview." } }, 503);
    if (scenario === "loading" && path === "/gateway/connections") return new Promise<Response>(() => {});
    if (scenario === "error" && path === "/gateway/connections") return reply({ error: { code: "unreachable", message: "Synthetic preview: broker unavailable." } }, 503);
    if (path === "/auth/state") return reply({ brokerReachable: true, initialized: scenario !== "bootstrap", authenticated: loggedIn && scenario !== "bootstrap", retryAfterSeconds: 0, sealStatus: scenario === "tamper" ? "modified" : "intact", modifiedGroups: ["connections"] });
    if (path === "/auth/logout") { loggedIn = false; return reply({}); }
    if (path === "/gateway/connections") return reply({ connections: scenario === "empty" ? [] : connections });
    if (path.endsWith("/test")) return reply({ ok: false, reachable: true, hostKey: "verified", authenticated: true, shell: "unknown", quoting: "failed", reason: "The login shell did not return the expected test words. Check the account shell and its startup output." });
    if (path.startsWith("/gateway/connections/")) {
      const c = connections.find(c => c.id === path.split("/")[3]);
      if (path.endsWith("/grants")) return reply({ grants: [] });
      if (c && path.split("/").length === 4) return reply({ connection: c, config: { address: "192.0.2.20", port: 22, username: "brig", fingerprint: "SHA256:" + "F".repeat(43), authentication: "key", allow: [], deny: [] } });
    }
    if ((init?.method ?? "GET") !== "GET") return reply({ error: { code: "preview", message: "Preview only: no changes were saved." } }, 409);
    return path in routes ? reply(routes[path]) : reply({ error: { code: "preview", message: "This synthetic endpoint has no fixture." } }, 404);
  };
  document.documentElement.dataset.preview = "true";
}
