// Thin client for the portal API. Errors are the broker's closed codes and fixed messages; nothing else is shown.
import { accessConfig, accessFrom, EMPTY_ACCESS, type SshAccess } from "./sshAccess";

export type ApiError = { code: string; message: string };
export type ApiResult<T> = { ok: true; data: T } | { ok: false; error: ApiError; detail?: unknown; status?: number };

let onSessionEnded: (() => void) | null = null;
/** Called when a request is refused because the session ended, so the app can show the login page. */
export function setSessionEndedHandler(handler: (() => void) | null) { onSessionEnded = handler; }

export async function call<T = any>(method: "GET" | "POST" | "DELETE", path: string, body?: unknown): Promise<ApiResult<T>> {
  try {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    // Required by the site on every state-changing request. A plain form or a cross-site navigation cannot add it.
    if (method !== "GET") headers["X-PirateBrig-Request"] = "1";
    const response = await fetch("/api" + path, { method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await response.text();
    const json = text ? JSON.parse(text) : null;
    if (response.ok) return { ok: true, data: json as T };
    if (response.status === 401 && !path.startsWith("/auth/")) onSessionEnded?.();
    return { ok: false, status: response.status, error: json?.error ?? { code: "http_" + response.status, message: "The request was refused." }, detail: json?.detail };
  } catch {
    return { ok: false, error: { code: "unreachable", message: "The portal did not answer." } };
  }
}

export const get = <T = any>(path: string) => call<T>("GET", path);
export const post = <T = any>(path: string, body: unknown = {}) => call<T>("POST", path, body);
export const del = <T = any>(path: string) => call<T>("DELETE", path);

/** The broker's message plus any field paths it reported. */
export function describe(r: { error: ApiError; detail?: unknown }) {
  const errors = (r.detail as { errors?: string[] } | undefined)?.errors;
  return r.error.message + (errors?.length ? " " + errors.join("; ") : "");
}

// ---------- shapes ----------

export type StartupFile = { dataDirectory: string | null; agentPipeName: string | null; adminPipeName: string | null; localMode: boolean; fixtureProvider: boolean };

/** Anonymous callers of a configured installation receive only the installation flags. */
export type BootstrapState = {
  brokerInstalled: boolean; adapterInstalled: boolean; configured: boolean; brokerStartedHere: boolean; mode?: "local" | "server" | "container";
  platform?: "windows" | "linux"; root?: string; currentSid?: string; insideCheckout?: boolean; clients?: string[]; adapterCommand?: string; startup?: StartupFile | null;
};

export type AuthState = {
  brokerReachable: boolean; initialized: boolean; authenticated: boolean; retryAfterSeconds: number;
  sealStatus?: "intact" | "modified" | null; modifiedGroups?: string[] | null;
};

export type BrokerStatus = {
  ready: boolean; isolation: string; platform?: string; gateway?: string; credentialBackend?: string; agentIdentities?: string[];
  inventoryRevision: number; enabledPhase: number; providers: string[]; extensions?: any[];
};

export type SettingsData = { values: Record<string, number>; limits: Record<string, { min: number; max: number }>; restartRequired: boolean };

export type Endpoint = { id: string; protocol: string; hostname: string; approvedAddresses: string[]; port: number; providerId: string; trustProfileId?: string | null };
export type Binding = { endpointId: string; purpose: string; credentialRef: string; generation?: number };
export type Service = { id: string; name: string; unit: string };
export type Connection = {
  id: string; displayName: string; kind: string; enabled: boolean; criticality: string; environment?: string; description?: string; tags?: string[];
  endpoints?: Endpoint[]; credentialBindings?: Binding[]; services?: Service[]; requestedCapabilities?: string[];
};
export type TrustProfile = { id: string; kind: string; fingerprints: string[]; provenance?: string };
export type Inventory = { resources: Connection[]; trustProfiles: TrustProfile[] };

export type Credential = { reference: string; kind: string; status: string; generation: number; backend?: string; createdAt?: string; rotatedAt?: string | null; expiresAt?: string | null };
export type Principal = { id: string; status: string; bindingKind?: string; bindingValue?: string };
export type Rule = { id: string; principalId: string; effect: string; action: string; resourceSelector: string; childSelector: string; enabled?: boolean };
export type Plan = { id: string; action: string; resourceId: string; state: string; digest: string; risk?: number; expiresAt?: string; requester?: string };
export type PlanDetail = { planId: string; digest: string; canonical: string; state: string; risk?: number; expiresAt?: string; requester?: string; fixtureOnly?: boolean };
export type Operation = { id: string; planId: string; state: string; verificationStatus?: string; acceptedAt?: string };
export type Token = { id: string; principalId: string; label: string; createdAt: string; expiresAt?: string | null; lastUsedAt?: string | null; revokedAt?: string | null };
export type TestResult = { resourceId: string; providerId: string; enabled: boolean; reachable: boolean; hostKey: string; authenticated?: boolean | null; latencyMs?: number | null; credential: string };
export type ProbeResult = { address: string; port: number; reachable: boolean; algorithm?: string | null; fingerprint?: string | null; pinned: boolean };
export type AuditEvent = { seq: number; timestamp: string; record: { channel: string; tool: string; principalId?: string; authorization: string; outcome: string; resourceId?: string; errorCode?: string } };

export async function loadInventory(): Promise<ApiResult<Inventory>> {
  const r = await get("/inventory");
  return r.ok ? { ok: true, data: { resources: r.data.document?.resources ?? [], trustProfiles: r.data.document?.trustProfiles ?? [] } } : r;
}

// ---------- constants ----------

export const PASSWORD_MIN = 12;
export const LOG_SOURCES = ["system", "container", "service"] as const;
export const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
export const ID_PATTERN = /^[a-z0-9][a-z0-9-]{1,62}$/;

/** Plain-language names for the groups the tamper seal reports. */
export const SEAL_GROUPS: Record<string, string> = {
  identities: "AI identities and client tokens",
  policy: "access rules",
  trust: "host key pins",
  hosts: "connections, addresses and credential bindings",
  settings: "log sources, maintenance windows and broker settings",
  "startup-file": "the broker startup file (broker.json)",
  "seal-missing": "the seal itself is missing",
  "seal-unreadable": "the seal itself is unreadable",
};

export const PROVIDER_NAMES: Record<string, string> = { "ssh-linux": "Linux over SSH", fixture: "Demo (synthetic)" };

/** Permissions a role grants beyond reading, used to tell an operator grant from an observer one. */
const OPERATOR_MARKER = "plan.create";

// ---------- connections ----------

export type ServiceRow = { name: string; unit: string };
export type Draft = {
  id: string; name: string; address: string; port: string; criticality: string; tags: string;
  docker: boolean; processes: boolean; changes: boolean; services: ServiceRow[];
  observeCredential: string; operateCredential: string; fingerprint: string; fetchedFingerprint: string;
};

export const EMPTY_DRAFT: Draft = {
  id: "", name: "", address: "", port: "22", criticality: "normal", tags: "", docker: true, processes: true, changes: false, services: [],
  observeCredential: "", operateCredential: "", fingerprint: "", fetchedFingerprint: "",
};

export function slug(text: string) {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48);
}

function capabilities(d: Pick<Draft, "docker" | "processes" | "changes">) {
  const caps = ["connectivity", "system.metrics", "system.logs", "systemd.services"];
  if (d.processes) caps.push("system.processes");
  if (d.docker) caps.push("docker.observe", "docker.logs");
  if (d.changes) { caps.push("systemd.control"); if (d.docker) caps.push("docker.control"); }
  return caps;
}

function bindings(endpointId: string, observe: string, operate: string): Binding[] {
  const list: Binding[] = [];
  if (observe) list.push({ endpointId, purpose: "observe", credentialRef: observe });
  if (operate) list.push({ endpointId, purpose: "operate", credentialRef: operate });
  return list;
}

const serviceId = (name: string) => "s_" + slug(name).replace(/-/g, "_");
const tagList = (tags: string) => tags.split(",").map(t => slug(t)).filter(Boolean);

/** The inventory document for a new Linux connection over SSH. It is created switched off and verified before it is enabled. */
export function draftDocument(d: Draft) {
  const endpointId = d.id + "-ssh", pin = "pin-" + d.id;
  return {
    schemaVersion: 1,
    // Recorded with how the fingerprint was obtained: typed in, or fetched and then confirmed by the administrator.
    trustProfiles: [{ id: pin, kind: "ssh-host-key", fingerprints: [d.fingerprint.trim()], provenance: d.fetchedFingerprint && d.fetchedFingerprint === d.fingerprint.trim() ? "fetched-and-confirmed" : "admin-entered" }],
    resources: [{
      id: d.id, displayName: d.name.trim() || d.id, kind: d.docker ? "docker-host" : "linux", enabled: false, criticality: d.criticality, tags: tagList(d.tags),
      endpoints: [{ id: endpointId, protocol: "ssh", hostname: "unresolved.invalid", approvedAddresses: [d.address.trim()], port: Number(d.port) || 22, providerId: "ssh-linux", trustProfileId: pin }],
      credentialBindings: bindings(endpointId, d.observeCredential, d.operateCredential),
      services: d.services.filter(s => s.name.trim() && s.unit.trim()).map(s => ({ id: serviceId(s.name), name: s.name.trim(), unit: s.unit.trim() })),
      requestedCapabilities: capabilities(d),
    }],
  };
}

/** The synthetic demonstration connection. Its provider never opens a network connection. */
export function demoDocument(id = "demo-linux-01") {
  return {
    schemaVersion: 1,
    trustProfiles: [{ id: "pin-" + id, kind: "ssh-host-key", fingerprints: ["SHA256:" + "A".repeat(43)] }],
    resources: [{
      id, displayName: "Demo Linux host", kind: "linux", enabled: true, description: "Synthetic demonstration host", tags: ["demo"],
      endpoints: [{ id: id + "-ssh", protocol: "ssh", hostname: "demo.example.invalid", approvedAddresses: ["192.0.2.10"], port: 22, providerId: "fixture", trustProfileId: "pin-" + id }],
      services: [{ id: "s_web", name: "web", unit: "nginx.service" }],
      requestedCapabilities: ["system.metrics", "systemd.services", "docker.observe", "connectivity", "docker.control", "systemd.control"],
    }],
  };
}

export type EditForm = { name: string; address: string; port: string; criticality: string; tags: string; docker: boolean; processes: boolean; changes: boolean; services: ServiceRow[]; observeCredential: string; operateCredential: string };

export const primaryEndpoint = (c: Connection) => c.endpoints?.[0];
export const bindingFor = (c: Connection, purpose: string) => c.credentialBindings?.find(b => b.purpose === purpose && b.endpointId === primaryEndpoint(c)?.id)?.credentialRef ?? "";
export const pinFor = (c: Connection, trust: TrustProfile[]) => trust.find(t => t.id === primaryEndpoint(c)?.trustProfileId);
export const isSsh = (c: Connection) => primaryEndpoint(c)?.providerId === "ssh-linux";

export function editFormFrom(c: Connection): EditForm {
  const caps = c.requestedCapabilities ?? [];
  const e = primaryEndpoint(c);
  return {
    name: c.displayName, address: e?.approvedAddresses?.[0] ?? "", port: String(e?.port ?? 22), criticality: c.criticality, tags: (c.tags ?? []).join(", "),
    docker: caps.includes("docker.observe"), processes: caps.includes("system.processes"), changes: caps.includes("systemd.control") || caps.includes("docker.control"),
    services: (c.services ?? []).map(s => ({ name: s.name, unit: s.unit })), observeCredential: bindingFor(c, "observe"), operateCredential: bindingFor(c, "operate"),
  };
}

/**
 * The document that applies an edit. It is built from the stored connection's own ids, so a connection created by
 * the command-line tool is edited in place just like one created here. The host key pin is never changed by an edit.
 */
export function editedDocument(c: Connection, f: EditForm) {
  const e = primaryEndpoint(c)!;
  const known = new Map((c.services ?? []).map(s => [s.name, s.id]));
  return {
    schemaVersion: 1,
    resources: [{
      id: c.id, displayName: f.name.trim() || c.id, kind: c.kind, enabled: c.enabled, criticality: f.criticality, environment: c.environment, description: c.description, tags: tagList(f.tags),
      endpoints: [{ ...e, approvedAddresses: [f.address.trim()], port: Number(f.port) || e.port }],
      credentialBindings: bindings(e.id, f.observeCredential, f.operateCredential),
      services: f.services.filter(s => s.name.trim() && s.unit.trim()).map(s => ({ id: known.get(s.name.trim()) ?? serviceId(s.name), name: s.name.trim(), unit: s.unit.trim() })),
      requestedCapabilities: capabilities(f),
    }],
  };
}

/** What an identity can do on one connection, judged from its rules. */
export function roleOn(rules: Rule[], principalId: string, connectionId: string): "none" | "observer" | "operator" {
  const mine = rules.filter(r => r.principalId === principalId && r.effect === "allow" && (r.resourceSelector === "id:" + connectionId || r.resourceSelector === "*"));
  if (mine.length === 0) return "none";
  return mine.some(r => r.action === OPERATOR_MARKER) ? "operator" : "observer";
}

export const hasLogs = (rules: Rule[], principalId: string, connectionId: string) =>
  rules.some(r => r.principalId === principalId && r.effect === "allow" && r.action === "logs.read" && (r.resourceSelector === "id:" + connectionId || r.resourceSelector === "*"));

export const when = (iso?: string | null) => (iso ? iso.slice(0, 16).replace("T", " ") : "");

/** Who an audit record is about, without the long account identifier. */
export const actor = (e: AuditEvent) => (e.record.channel === "admin" ? "administrator" : e.record.principalId ?? (e.record.channel === "gateway" ? "unknown client" : "unknown caller"));

/** The administrator looking at a page: listings and status reads. Hidden by default so real activity stands out. */
export const isAdminRead = (e: AuditEvent) => e.record.channel === "admin" && e.record.outcome === "success" && /\.(list|export|get|show|status|state|session)$/.test(e.record.tool);

// ---------- connections of every type (ADR 029, 030) ----------

export type OperationInfo = { name: string; title: string; description: string; risk: "read" | "write" | "destructive" | "unbounded"; readOnly: boolean; tool: string };
export type ConnectorInfo = { type: string; title: string; description: string; requiresSecret: boolean; acceptsSecret?: boolean; oauth?: boolean; remember: boolean; operations: OperationInfo[] };
export type GatewayConnection = { id: string; type: string; name: string; enabled: boolean; revision: number; hasSecret: boolean; createdAt: string; updatedAt: string; grants: number };
export type GrantRow = {
  id: string; principalId: string; connectionId: string; operation: string; mode: "allow" | "ask" | "deny"; allowAll: boolean; rawShell: boolean;
  startsAt: string; expiresAt?: string | null; createdAt: string; note: string; revokedAt?: string | null; active: boolean;
};
export type ChatChannel = {
  kind: "slack" | "discord"; configured: boolean; enabled: boolean; channel?: string; approvers: string[]; maxRisk: string; standing?: boolean;
  hasBotToken?: boolean; hasAppToken?: boolean; state: string; lastError?: string | null;
};
export const CHAT_KINDS: Record<string, { title: string; channelHint: string; userHint: string; example: string }> = {
  slack: { title: "Slack", channelHint: "Channel ID, such as C0123456789 (not the name).", userHint: "Slack member IDs, such as U0123456789. Open a profile, then More, then Copy member ID.", example: "C0123456789" },
  discord: { title: "Discord", channelHint: "Channel ID, a long number. Turn on Developer Mode, then right-click the channel and Copy Channel ID.", userHint: "Discord user IDs, long numbers. Right-click a person and Copy User ID.", example: "123456789012345678" },
};

export type ApprovalRow = {
  id: string; principalId: string; connectionId: string; operation: string; digest: string; summary: string; reason: string; risk: number;
  state: string; createdAt: string; expiresAt: string; decidedAt?: string | null; decidedBy?: string | null; decision?: string | null;
};
export type ApprovalDetail = { approval: ApprovalRow; arguments: unknown; remember: boolean; pattern?: boolean; digestRequired: boolean; /** The connection says a person must decide this one request, so it can be approved once and no other way. */ review?: boolean };

/**
 * What a word left open in an allowed command may be. These mirror the broker's rules, which are the ones that count (the broker refuses
 * anything else); here they only decide which choices a word is offered. Neither kind can hold a space, quote, glob, slash or separator, and
 * neither can start with "-", so an open word is always one plain word.
 */
export type WordChoice = "exact" | "name" | "number";
export const OPEN_WORD_RULES: Record<Exclude<WordChoice, "exact">, { label: string; test: RegExp }> = {
  name: { label: "any name", test: /^[A-Za-z0-9_.@:,%+=][A-Za-z0-9_.@:,%+=-]{0,127}$/ },
  number: { label: "any number", test: /^[0-9]{1,9}$/ },
};
export const MAX_OPEN_WORDS = 4;
export type Verdict = "listed" | "unlisted" | "blocked" | "review";
export type RuleCheckResult = { verdict: Verdict; summary: string; reason?: string | null; underAllowAll: Verdict };
export type GatewayTest = {
  ok: boolean; reachable?: boolean; hostKey?: string; authenticated?: boolean | null; quoting?: string; reason?: string | null; detail?: string;
  /** Strict SSH: whether the helper on the host is the reviewed one, and whether the typed operations can run. */
  helper?: string | null; helperReviewed?: "matches" | "differs" | "older" | "unknown"; helperDigest?: string | null; expectedHelperDigest?: string; expectedHelperVersion?: string; typedOperations?: "ready" | "not_ready" | null;
  /** A connection whose typed actions go through the account's login shell: whether the marker framing works, whether the start-up files print anything, and which programs the host lacks. */
  framing?: "ok" | "failed"; shellNoise?: boolean | null; shellTools?: { missing: string[] } | null;
  /** SSH without the helper: the family of the account's login shell, which decides how a command is sent (ADR 050). */
  shell?: "posix" | "csh" | "unknown" | null;
};
/** The login shell's family, in words. */
export const LOGIN_SHELL_WORDS: Record<"posix" | "csh" | "unknown", string> = {
  posix: "a POSIX shell (sh, bash, zsh); commands are sent as they are",
  csh: "csh or tcsh; commands are handed to /bin/sh, so they run as on any other host",
  unknown: "not one PirateBrig can quote for (fish?); no command is sent to it",
};
export type PublicKey = { algorithm: string; authorizedKey: string; fingerprint: string };
export type SshSetupInfo = {
  connection: { id: string; name: string; revision: number }; account: string;
  /** "helper" (the reviewed helper behind a forced command) or "login_shell" (fixed commands through the account's login shell, no helper). */
  transport?: "helper" | "login_shell";
  helper?: { path: string; version: string; sha256: string; bytes: number } | null;
  publicKey?: PublicKey; sudoers: { needed: boolean; commands: string[]; file: string }; sshdDropIn: string; keyFile: string; kubernetesRbac?: string; instructions: string;
};

export const RISK_NAMES = ["read", "write", "destructive", "unbounded"] as const;
export const riskLabel = (n: number) => RISK_NAMES[n] ?? "unknown";

/** "in 1 h 59 min", for a grant that ends. */
export function remaining(iso: string | null | undefined, now = Date.now()) {
  if (!iso) return "until revoked";
  const ms = new Date(iso).getTime() - now;
  if (ms <= 0) return "ended";
  const minutes = Math.ceil(ms / 60000);
  return minutes >= 60 ? `in ${Math.floor(minutes / 60)} h ${minutes % 60} min` : `in ${minutes} min`;
}

/** "fetched" is the fingerprint the broker read from the network, if the administrator used that; it must be confirmed against the host before saving. */
export type SshForm = {
  address: string; port: string; username: string; fingerprint: string; authentication: "key" | "password"; allow: string; deny: string; acknowledgeRisky: boolean; fetched: string; confirmed: boolean; mode: "standard" | "strict"; helper: string;
  /** What the broker may look at and change on the host (ADR 043). */
  access: SshAccess;
  /** For a new key sign-in: let PirateBrig make the key pair (the private half never leaves the broker), or paste one. */
  keySource: "generate" | "paste";
};
export const DEFAULT_HELPER = "/usr/local/sbin/piratebrig-exec";
export const EMPTY_SSH: SshForm = { address: "", port: "22", username: "", fingerprint: "", authentication: "key", allow: "", deny: "", acknowledgeRisky: false, fetched: "", confirmed: false, mode: "standard", helper: DEFAULT_HELPER, access: EMPTY_ACCESS, keySource: "generate" };
export const needsHostKeyConfirmation = (f: SshForm) => !!f.fetched && f.fetched === f.fingerprint.trim() && !f.confirmed;
const lines = (text: string) => text.split("\n").map(l => l.trim()).filter(Boolean);
/** "mode" and "helper" are sent only for strict mode, so a standard connection's document is unchanged. The login shell is never combined with the helper, so a strict connection sends no "viaShell". */
export const sshConfig = (f: SshForm) => ({
  address: f.address.trim(), port: Number(f.port) || 22, username: f.username.trim(), fingerprint: f.fingerprint.trim(), authentication: f.authentication,
  allow: lines(f.allow), deny: lines(f.deny), acknowledgeRisky: f.acknowledgeRisky || f.access.allowEverything,
  ...(f.mode === "strict" ? { mode: "strict", helper: f.helper.trim() || DEFAULT_HELPER } : {}),
  ...accessConfig(f.mode === "strict" ? { ...f.access, viaShell: [] } : f.access),
});
export const sshFormFrom = (c: any): SshForm => ({
  address: c.address ?? "", port: String(c.port ?? 22), username: c.username ?? "", fingerprint: c.fingerprint ?? "", authentication: c.authentication === "password" ? "password" : "key",
  allow: (c.allow ?? []).join("\n"), deny: (c.deny ?? []).join("\n"), acknowledgeRisky: !!c.acknowledgeRisky, fetched: "", confirmed: false,
  mode: c.mode === "strict" ? "strict" : "standard", helper: c.helper ?? DEFAULT_HELPER, access: accessFrom(c), keySource: "paste",
});
export type DemoForm = { allowedKeys: string; blockedKeys: string };
export const demoConfig = (f: DemoForm) => ({ allowedKeys: lines(f.allowedKeys), blockedKeys: lines(f.blockedKeys) });
export const demoFormFrom = (c: any): DemoForm => ({ allowedKeys: (c.allowedKeys ?? []).join("\n"), blockedKeys: (c.blockedKeys ?? []).join("\n") });

/** Allow-all for a few hours: the common temporary grant. */
export const TEMPORARY_CHOICES = [{ label: "1 hour", hours: 1 }, { label: "2 hours", hours: 2 }, { label: "8 hours", hours: 8 }, { label: "24 hours", hours: 24 }] as const;

// ---------- Google sign-in (ADR 029) ----------

/** Where Google sends the browser back to. It must be registered in the administrator's Google Cloud OAuth client. */
export const oauthRedirectUri = () => `http://127.0.0.1:${window.location.port}/oauth/callback`;

export type OAuthReturn = { state: string; code: string; error: string };

/** What Google put on the address when it sent the browser back to this portal, or null on any other page. Reading has no side effects. */
export function readOAuthReturn(loc: Pick<Location, "pathname" | "search"> = window.location): OAuthReturn | null {
  if (loc.pathname !== "/oauth/callback") return null;
  const q = new URLSearchParams(loc.search);
  return { state: q.get("state") ?? "", code: q.get("code") ?? "", error: q.get("error") ?? "" };
}

/** Leaving the portal for another address (Google's consent screen). A seam so tests can see where it would go. */
export const browser = { goTo: (url: string) => { window.location.assign(url); } };
