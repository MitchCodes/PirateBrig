// Setup forms for connection types, described as data. One renderer (pages/connectorForm.tsx) turns a spec into fields,
// and the functions here turn field values into the configuration document and the secret the broker expects, and back.
// The broker still checks everything; these forms exist so nobody has to write the document by hand.

export type Option = readonly [value: string, label: string];

type Base = { key: string; label: string; hint?: string };
export type FieldDef =
  | (Base & { kind: "text"; placeholder?: string; required?: boolean })
  | (Base & { kind: "number"; placeholder?: string })
  | (Base & { kind: "check"; default?: boolean; warn?: boolean })
  | (Base & { kind: "select"; options: readonly Option[]; default: string })
  | (Base & { kind: "lines"; placeholder?: string })
  | (Base & { kind: "perms"; options: readonly Option[]; default: readonly string[] })
  // One object per line, written as words: "origin https://example.test/repo.git" gives {name, url}.
  | (Base & { kind: "records"; placeholder?: string; words: readonly string[]; flags?: { word: string; key: string } });

export type SecretField = { key: string; label: string; hint?: string; multiline?: boolean; optional?: boolean };
export type SecretDef =
  /** The whole secret is one string: a token, key or password. */
  | { kind: "token"; label: string; hint: string; optional?: boolean }
  /** The secret is a small JSON object made from these fields. Empty optional fields are left out. */
  | { kind: "json"; hint: string; fields: readonly SecretField[]; optional?: boolean };

export type FormSpec = {
  type: string;
  intro?: string;
  fields: readonly FieldDef[];
  secret?: SecretDef;
  /** Sign-in with Google happens on the connection page after it is created. */
  google?: boolean;
  notes?: readonly string[];
};

export type Values = Record<string, string | boolean | string[]>;


const timeout = (max: number): FieldDef => ({ kind: "number", key: "timeoutSeconds", label: "Time limit (seconds)", hint: `1 to ${max}.`, placeholder: "default" });

const SQL_FIELDS = (port: number, tableHint: string): readonly FieldDef[] => [
  { kind: "text", key: "host", label: "Host", required: true, hint: "A host name or address.", placeholder: "db.example.test" },
  { kind: "number", key: "port", label: "Port", placeholder: String(port) },
  { kind: "text", key: "database", label: "Database", required: true },
  { kind: "text", key: "username", label: "User", required: true, hint: "Use an account that can do only what the agent should be able to do." },
  { kind: "check", key: "tls", label: "Encrypt the connection (TLS)", default: true, hint: "Required unless the server is on this machine." },
  { kind: "lines", key: "allowTables", label: "Allowed tables", hint: tableHint + " Use * for all. Anything else needs your approval." },
  { kind: "lines", key: "denyTables", label: "Blocked tables", hint: "Always refused, whatever else is granted." },
  { kind: "number", key: "maxRows", label: "Most rows returned", placeholder: "200" },
  timeout(120),
];

const SQL_SECRET: SecretDef = {
  kind: "json", hint: "Encrypted by the broker and never shown again. Add the server's CA certificate (PEM) to pin it instead of the system's trust store.",
  fields: [{ key: "password", label: "Password" }, { key: "ca", label: "Server CA certificate (optional)", multiline: true, optional: true }],
};

const EXEC_NOTE = "Rules for commands are written as patterns that must match the whole command, such as ls .* or cat /var/log/[a-z.]+. A pattern that allows a program able to run other programs allows anything; the broker names such rules and asks you to confirm.";

export const FORMS: Record<string, FormSpec> = {
  directory: {
    type: "directory",
    intro: "Give agents a folder to list, read, write and delete files in. Nothing outside it can be reached, and links that lead out of it are refused.",
    fields: [
      { kind: "text", key: "root", label: "Folder", required: true, placeholder: "C:\\Users\\you\\notes or /srv/notes", hint: "An absolute path to an existing folder, not a drive root." },
      { kind: "lines", key: "allow", label: "Allowed paths", hint: "Patterns relative to the folder: names, *, ** and ?. These run at once; everything else needs your approval." },
      { kind: "lines", key: "deny", label: "Blocked paths", hint: "Always refused, such as .git/** or **/*.pem." },
      { kind: "number", key: "maxReadBytes", label: "Largest file read (bytes)", placeholder: "1048576" },
    ],
  },
  sqlite: {
    type: "sqlite",
    intro: "An SQLite database file. Queries run read-only; changes need the matching permission.",
    fields: [
      { kind: "text", key: "path", label: "Database file", required: true, placeholder: "C:\\data\\app.db or /srv/app.db", hint: "An absolute path to an existing file. It is never created." },
      { kind: "lines", key: "allowTables", label: "Allowed tables", hint: "Letters, digits and _. Use * for all. Anything else needs your approval." },
      { kind: "lines", key: "denyTables", label: "Blocked tables", hint: "Always refused." },
      { kind: "number", key: "maxRows", label: "Most rows returned", placeholder: "200" },
      timeout(120),
    ],
  },
  git: {
    type: "git",
    intro: "An existing git repository on this machine. Agents use fixed git operations; there are no credentials, so only remotes that need none work.",
    fields: [
      { kind: "text", key: "path", label: "Repository folder", required: true, placeholder: "C:\\src\\project or /srv/project", hint: "The folder that contains .git." },
      { kind: "records", key: "remotes", label: "Remotes", words: ["name", "url"], placeholder: "origin https://example.test/project.git", hint: "One per line: a name, then a local path, file:// or https:// address with no user name or password." },
      { kind: "lines", key: "allowBranches", label: "Allowed branches", hint: "Patterns such as feature/*. Pushing to these runs at once; any other branch needs your approval." },
      { kind: "lines", key: "denyBranches", label: "Blocked branches", hint: "Always refused, such as main." },
      { kind: "check", key: "allowForcePush", label: "Allow force pushes", default: false, warn: true },
      { kind: "text", key: "authorName", label: "Commit author name", placeholder: "AI agent" },
      { kind: "text", key: "authorEmail", label: "Commit author email", placeholder: "agent@example.test" },
      timeout(300),
    ],
  },
  smtp: {
    type: "smtp",
    intro: "Send mail through your own SMTP server. Agents can only send, only from this address, and only to recipients you allow.",
    fields: [
      { kind: "text", key: "host", label: "Server", required: true, placeholder: "smtp.example.test" },
      { kind: "number", key: "port", label: "Port", placeholder: "587" },
      { kind: "select", key: "security", label: "Encryption", default: "starttls", options: [["starttls", "STARTTLS (port 587)"], ["tls", "TLS from the start (port 465)"], ["none", "None (this machine only)"]] },
      { kind: "text", key: "username", label: "User name", hint: "Leave empty for a server that needs no sign-in." },
      { kind: "text", key: "from", label: "Send from", required: true, placeholder: "agent@example.test" },
      { kind: "text", key: "fromName", label: "Sender name", placeholder: "AI agent" },
      { kind: "lines", key: "allowRecipients", label: "Allowed recipients", hint: "An address, or *@domain. Mail to these is sent at once; any other recipient needs your approval." },
      { kind: "lines", key: "denyRecipients", label: "Blocked recipients", hint: "Always refused." },
      { kind: "number", key: "maxRecipients", label: "Most recipients per message", placeholder: "10" },
      { kind: "number", key: "maxPerHour", label: "Most messages per hour", placeholder: "20" },
      timeout(120),
    ],
    secret: { kind: "token", label: "Password", hint: "Encrypted by the broker and never shown again. Leave empty if the server needs no sign-in.", optional: true },
  },
  github: {
    type: "github",
    intro: "GitHub through a fine-grained personal access token. Give the token only the repositories and permissions the agent needs; the rules below narrow it further.",
    fields: [
      { kind: "lines", key: "allowRepos", label: "Allowed repositories", hint: "owner/name, or owner/* for every repository of an owner. These run at once; anything else needs your approval." },
      { kind: "lines", key: "denyRepos", label: "Blocked repositories", hint: "Always refused." },
      { kind: "lines", key: "protectedBranches", label: "Protected branches", hint: "Writes to these are refused. Patterns such as main or release/*." },
    ],
    secret: { kind: "token", label: "Access token", hint: "A fine-grained token starting github_pat_. Encrypted by the broker and never shown again." },
  },
  slack: {
    type: "slack",
    intro: "Slack through a bot token. This is separate from the Slack approval channel under Approvals, which must use its own app.",
    fields: [
      { kind: "lines", key: "allowChannels", label: "Allowed channels", hint: "Channel IDs such as C0123456789, not names. Actions in these run at once; any other channel needs your approval." },
      { kind: "lines", key: "denyChannels", label: "Blocked channels", hint: "Always refused." },
      { kind: "lines", key: "allowUsers", label: "People who may be messaged directly", hint: "Member IDs such as U0123456789." },
      { kind: "lines", key: "denyUsers", label: "People who are never messaged", hint: "Member IDs." },
    ],
    secret: { kind: "token", label: "Bot token", hint: "Starts xoxb-. Encrypted by the broker and never shown again." },
  },
  discord: {
    type: "discord",
    intro: "Discord through a bot token, for one server. This is separate from the Discord approval channel under Approvals, which must use its own bot.",
    fields: [
      { kind: "text", key: "guild", label: "Server ID", required: true, hint: "A long number. Turn on Developer Mode, right-click the server, Copy Server ID." },
      { kind: "lines", key: "allowChannels", label: "Allowed channels", hint: "Channel IDs, long numbers. Actions in these run at once; any other channel needs your approval." },
      { kind: "lines", key: "denyChannels", label: "Blocked channels", hint: "Always refused." },
      { kind: "lines", key: "allowUsers", label: "People who may be messaged directly", hint: "User IDs, long numbers." },
      { kind: "lines", key: "denyUsers", label: "People who are never messaged", hint: "User IDs." },
    ],
    secret: { kind: "token", label: "Bot token", hint: "Encrypted by the broker and never shown again." },
  },
  pinecone: {
    type: "pinecone",
    intro: "Pinecone vector indexes. Agents can query, fetch, upsert and delete in the indexes you allow.",
    fields: [
      { kind: "lines", key: "allowIndexes", label: "Allowed indexes", hint: "An index name, or index/namespace. These run at once; anything else needs your approval." },
      { kind: "lines", key: "denyIndexes", label: "Blocked indexes", hint: "Always refused." },
    ],
    secret: { kind: "token", label: "API key", hint: "Encrypted by the broker and never shown again." },
  },
  gmail: {
    type: "gmail",
    intro: "Gmail through your own Google Cloud project. You create the OAuth client; PirateBrig never uses a shared one, and the client secret and tokens stay inside the broker.",
    google: true,
    fields: [
      { kind: "perms", key: "permissions", label: "Permissions this connection may ever use", default: ["read"], hint: "A ceiling: agents can be granted less, never more. Google is asked only for what is ticked.",
        options: [["read", "Read and search mail"], ["compose", "Create drafts"], ["send", "Send mail"], ["modify", "Change labels, archive, trash"], ["delete", "Delete permanently (needs full access)"]] },
      { kind: "lines", key: "allowLabels", label: "Labels agents may read", hint: "Label IDs such as INBOX or Label_123." },
      { kind: "lines", key: "denyLabels", label: "Labels agents may never read", hint: "Label IDs." },
      { kind: "lines", key: "allowRecipients", label: "Allowed recipients", hint: "An address, or *@domain. Mail to these is sent at once; any other recipient needs your approval." },
      { kind: "lines", key: "denyRecipients", label: "Blocked recipients", hint: "Always refused." },
      { kind: "number", key: "maxRecipients", label: "Most recipients per message", placeholder: "10" },
      { kind: "number", key: "maxPerHour", label: "Most messages per hour", placeholder: "20" },
    ],
    secret: { kind: "json", hint: "From your Google Cloud project: APIs & Services, Credentials, OAuth client ID, type Web application. Encrypted by the broker and never shown again.", fields: [{ key: "clientId", label: "OAuth client ID" }, { key: "clientSecret", label: "OAuth client secret" }] },
  },
  gdrive: {
    type: "gdrive",
    intro: "Google Drive through your own Google Cloud project. You create the OAuth client; the client secret and tokens stay inside the broker.",
    google: true,
    fields: [
      { kind: "perms", key: "permissions", label: "Permissions this connection may ever use", default: ["read"], hint: "A ceiling: agents can be granted less, never more.",
        options: [["read", "List and read files"], ["write", "Create, update and trash files"], ["share", "Share files with other people"]] },
      { kind: "lines", key: "rootFolders", label: "Folders agents may use", hint: "Drive folder IDs, from the folder's address. Empty means the whole Drive." },
      { kind: "lines", key: "denyFolders", label: "Folders agents may never use", hint: "Drive folder IDs." },
      { kind: "lines", key: "allowRecipients", label: "People files may be shared with", hint: "An address, or *@domain." },
      { kind: "lines", key: "denyRecipients", label: "People files are never shared with", hint: "Always refused." },
    ],
    secret: { kind: "json", hint: "From your Google Cloud project: APIs & Services, Credentials, OAuth client ID, type Web application. Encrypted by the broker and never shown again.", fields: [{ key: "clientId", label: "OAuth client ID" }, { key: "clientSecret", label: "OAuth client secret" }] },
  },
  docker: {
    type: "docker",
    intro: "A Docker engine. Containers are confined by the lists below, and anything that would widen reach (privileged mode, host networking, mounts you did not list) is refused.",
    fields: [
      { kind: "text", key: "endpoint", label: "Engine address", required: true, placeholder: "unix:///var/run/docker.sock", hint: "unix:///path, npipe:////./pipe/docker_engine, or tcp://host:2376." },
      { kind: "check", key: "tls", label: "Use TLS (for a tcp:// address)", default: false, hint: "Required for a tcp:// address on another machine." },
      { kind: "lines", key: "allowImages", label: "Images that may be run", hint: "Names or patterns such as nginx:* ." },
      { kind: "lines", key: "denyImages", label: "Images that are never run" },
      { kind: "lines", key: "allowContainers", label: "Containers agents may see", hint: "Names or patterns. Empty means all." },
      { kind: "lines", key: "denyContainers", label: "Containers agents may never see" },
      { kind: "records", key: "mounts", label: "Folders a container may mount", words: ["path"], flags: { word: "rw", key: "writable" }, placeholder: "/srv/data rw", hint: "One per line: an absolute folder, then rw to allow writing. No other host folder can be mounted." },
      { kind: "check", key: "allowPublicPorts", label: "Allow publishing ports on all interfaces", default: false, warn: true },
      { kind: "number", key: "maxMemoryMb", label: "Most memory per container (MB)", placeholder: "512" },
      { kind: "lines", key: "execAllow", label: "Commands that run at once inside a container", hint: EXEC_NOTE },
      { kind: "lines", key: "execDeny", label: "Commands that are always refused inside a container" },
      { kind: "check", key: "acknowledgeRisky", label: "I understand: allow rules that can run anything", default: false, warn: true },
      timeout(300),
    ],
    secret: { kind: "json", optional: true, hint: "Only for TLS to a tcp:// engine: its CA, and the client certificate and key (PEM). Leave all three empty for a local socket.",
      fields: [{ key: "ca", label: "CA certificate", multiline: true, optional: true }, { key: "cert", label: "Client certificate", multiline: true, optional: true }, { key: "key", label: "Client key", multiline: true, optional: true }] },
  },
  kubernetes: {
    type: "kubernetes",
    intro: "A Kubernetes cluster through the API server, with a service-account token. Give that account only what the agent needs; these rules narrow it further. Secrets are never reachable.",
    fields: [
      { kind: "text", key: "server", label: "API server", required: true, placeholder: "https://cluster.example.test:6443", hint: "An https address (http only for this machine)." },
      { kind: "lines", key: "allowNamespaces", label: "Allowed namespaces", hint: "Names or patterns. Actions in these run at once; any other namespace needs your approval." },
      { kind: "lines", key: "denyNamespaces", label: "Blocked namespaces", hint: "Always refused, such as kube-system." },
      { kind: "perms", key: "allowKinds", label: "Kinds of resource agents may use", default: ["pods", "deployments", "services", "configmaps", "events"],
        options: [["pods", "Pods"], ["services", "Services"], ["configmaps", "ConfigMaps"], ["events", "Events"], ["deployments", "Deployments"], ["statefulsets", "StatefulSets"], ["daemonsets", "DaemonSets"], ["replicasets", "ReplicaSets"], ["jobs", "Jobs"], ["cronjobs", "CronJobs"], ["ingresses", "Ingresses"]] },
      { kind: "lines", key: "allowImages", label: "Images that may be deployed", hint: "Names or patterns." },
      { kind: "lines", key: "denyImages", label: "Images that are never deployed" },
      { kind: "number", key: "maxReplicas", label: "Most replicas", placeholder: "10" },
      { kind: "lines", key: "execAllow", label: "Commands that run at once inside a pod", hint: EXEC_NOTE },
      { kind: "lines", key: "execDeny", label: "Commands that are always refused inside a pod" },
      { kind: "check", key: "acknowledgeRisky", label: "I understand: allow rules that can run anything", default: false, warn: true },
      timeout(300),
    ],
    secret: { kind: "json", hint: "The service-account token, and the cluster's CA certificate (PEM) to pin it instead of the system's trust store. Encrypted by the broker and never shown again.",
      fields: [{ key: "token", label: "Service-account token", multiline: true }, { key: "ca", label: "Cluster CA certificate (optional)", multiline: true, optional: true }] },
  },
  postgres: { type: "postgres", intro: "A PostgreSQL database. Queries run in a read-only transaction and the plan is checked before anything runs.", fields: SQL_FIELDS(5432, "Names, or schema.table."), secret: SQL_SECRET },
  mysql: { type: "mysql", intro: "A MySQL or MariaDB database. Queries run in a read-only transaction and the plan is checked before anything runs.", fields: SQL_FIELDS(3306, "Names, or schema.table."), secret: SQL_SECRET,
    notes: ["MySQL parameters are written as ?."] },
  sqlserver: { type: "sqlserver", intro: "A Microsoft SQL Server database. SQL Server has no read-only transaction, so give the account only the rights the agent needs; the plan is still checked before anything runs.", fields: SQL_FIELDS(1433, "Names, or schema.table."), secret: SQL_SECRET,
    notes: ["A pinned CA certificate is not supported for SQL Server; the system's trust store is used."] },
  mongodb: {
    type: "mongodb",
    intro: "A MongoDB database. Aggregation is limited to read-style stages; server-side JavaScript and writing stages are refused.",
    fields: [
      { kind: "text", key: "host", label: "Host", required: true, placeholder: "mongo.example.test" },
      { kind: "number", key: "port", label: "Port", placeholder: "27017" },
      { kind: "text", key: "database", label: "Database", required: true },
      { kind: "text", key: "username", label: "User", required: true },
      { kind: "text", key: "authDatabase", label: "Authentication database", placeholder: "admin" },
      { kind: "check", key: "tls", label: "Encrypt the connection (TLS)", default: true, hint: "Required unless the server is on this machine." },
      { kind: "lines", key: "allowCollections", label: "Allowed collections", hint: "Names. Use * for all. Anything else needs your approval." },
      { kind: "lines", key: "denyCollections", label: "Blocked collections", hint: "Always refused." },
      { kind: "number", key: "maxDocuments", label: "Most documents returned", placeholder: "100" },
      timeout(120),
    ],
    secret: SQL_SECRET,
  },
};

// ---------- values <-> configuration ----------

const lines = (text: string) => text.split("\n").map(l => l.trim()).filter(Boolean);

export function defaultValues(spec: FormSpec): Values {
  const v: Values = {};
  for (const f of spec.fields) {
    v[f.key] = f.kind === "check" ? !!f.default : f.kind === "select" ? f.default : f.kind === "perms" ? [...f.default] : "";
  }
  return v;
}

function recordLine(f: Extract<FieldDef, { kind: "records" }>, o: any): string {
  const words = f.words.map(w => String(o?.[w] ?? ""));
  if (f.flags && o?.[f.flags.key]) words.push(f.flags.word);
  return words.join(" ");
}

/** Field values from a stored configuration. Keys the form does not know are returned separately, so saving never drops them. */
export function valuesFromConfig(spec: FormSpec, config: any): { values: Values; extra: Record<string, unknown> } {
  const values = defaultValues(spec);
  const known = new Set(spec.fields.map(f => f.key));
  for (const f of spec.fields) {
    const stored = config?.[f.key];
    if (stored === undefined || stored === null) continue;
    if (f.kind === "check") values[f.key] = !!stored;
    else if (f.kind === "select") values[f.key] = String(stored);
    else if (f.kind === "perms") values[f.key] = Array.isArray(stored) ? stored.map(String) : [];
    else if (f.kind === "lines") values[f.key] = Array.isArray(stored) ? stored.join("\n") : "";
    else if (f.kind === "records") values[f.key] = Array.isArray(stored) ? stored.map(o => recordLine(f, o)).join("\n") : "";
    else values[f.key] = String(stored);
  }
  const extra: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(config ?? {})) if (!known.has(k)) extra[k] = v;
  return { values, extra };
}

/** The configuration document. Empty text and number fields are left out, so the connector's own defaults apply. */
export function configFromValues(spec: FormSpec, values: Values, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const config: Record<string, unknown> = { ...extra };
  for (const f of spec.fields) {
    const v = values[f.key];
    switch (f.kind) {
      case "text": { const t = String(v ?? "").trim(); if (t) config[f.key] = t; break; }
      case "number": { const t = String(v ?? "").trim(); if (t && Number.isFinite(Number(t))) config[f.key] = Number(t); break; }
      case "check": config[f.key] = !!v; break;
      case "select": config[f.key] = String(v ?? f.default); break;
      case "perms": config[f.key] = Array.isArray(v) ? v : []; break;
      case "lines": { const l = lines(String(v ?? "")); if (l.length > 0 || f.key in extra) config[f.key] = l; break; }
      case "records": {
        const out = lines(String(v ?? "")).map(line => {
          const w = line.split(/\s+/);
          const o: Record<string, unknown> = {};
          f.words.forEach((name, i) => { o[name] = w[i] ?? ""; });
          if (f.flags) o[f.flags.key] = w.slice(f.words.length).includes(f.flags.word);
          return o;
        });
        if (out.length > 0 || f.key in extra) config[f.key] = out;
        break;
      }
    }
  }
  return config;
}

/** The secret as the broker expects it, or undefined when nothing was entered (an edit then keeps the stored one). */
export function secretFromValues(spec: FormSpec, secrets: Record<string, string>): string | undefined {
  const s = spec.secret;
  if (!s) return undefined;
  if (s.kind === "token") { const t = (secrets.secret ?? "").trim(); return t || undefined; }
  const obj: Record<string, string> = {};
  for (const f of s.fields) { const t = (secrets[f.key] ?? "").trim(); if (t) obj[f.key] = t; }
  return Object.keys(obj).length > 0 ? JSON.stringify(obj) : undefined;
}

/** Why the form cannot be sent yet, or null. The broker checks the rest and reports each field. */
export function missing(spec: FormSpec, values: Values, secrets: Record<string, string>, editing: boolean): string | null {
  for (const f of spec.fields) if (f.kind === "text" && f.required && !String(values[f.key] ?? "").trim()) return f.label + " is needed";
  const s = spec.secret;
  if (s && !editing && !s.optional) {
    if (s.kind === "token" && !(secrets.secret ?? "").trim()) return s.label + " is needed";
    if (s.kind === "json") for (const f of s.fields) if (!f.optional && !(secrets[f.key] ?? "").trim()) return f.label + " is needed";
  }
  if (s?.kind === "json" && s.optional) {
    // All or nothing for a certificate bundle: a half-filled one would only fail later.
    const filled = s.fields.filter(f => (secrets[f.key] ?? "").trim()).length;
    if (spec.type === "docker" && filled > 0 && filled < s.fields.length) return "Enter the CA, the client certificate and the client key together, or none of them";
  }
  return null;
}
