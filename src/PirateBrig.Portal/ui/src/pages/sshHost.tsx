// The settings of an SSH connection and its Host setup tab: what the broker may look at and change on a Linux host, and the text the
// owner's own AI agent follows to set the host up (ADR 043 to 047). The broker checks every setting again; nothing here is a boundary.
import { useState, type ReactNode } from "react";
import { FINGERPRINT, post, type GatewayConnection, type GatewayTest, type ProbeResult, type SshForm, type SshSetupInfo } from "../api";
import {
  LIMITS, VERB_NAMES, containerProblem, namespaceProblem, pathProblem, programProblem, summaryOf, typedOn,
  type Mode, type ScopedFour, type SshAccess, type Verb, type Verbs, type FileEntry,
} from "../sshAccess";
import { Badge, Callout, Check, Confirm, Disclosure, Field, Icon, ListEditor, Snippet, Spinner, TriState, useAction, useLoad } from "../ui";

// ---------- small pieces ----------

export function RuleLines({ label, hint, value, onChange, placeholder = "one pattern per line" }: { label: string; hint: string; value: string; onChange: (v: string) => void; placeholder?: string }) {
  return (
    <Field label={label} hint={hint}>
      <textarea aria-label={label} className="rules" rows={5} spellCheck={false} value={value} onChange={e => onChange(e.target.value)} placeholder={placeholder} />
    </Field>
  );
}

/** One group of settings: a title, what is switched on in a few words, and a ribbon when something else overrides it. */
function Section(props: { title: string; summary?: string; tone?: "danger"; overridden?: boolean; children: ReactNode; id?: string }) {
  return (
    <section className={"subcard" + (props.tone ? " " + props.tone : "") + (props.overridden ? " is-overridden" : "")} aria-label={props.title} id={props.id}>
      <header className="subcard-head">
        <h3>{props.title}</h3>
        {props.overridden ? <Badge tone="bad">Overridden by Allow everything</Badge> : props.summary && <span className="muted small">{props.summary}</span>}
      </header>
      {props.children}
    </section>
  );
}

function AccessRow(props: { group: string; label: string; hint: string; value: Mode; onChange: (m: Mode) => void; disabled: boolean; caution?: boolean }) {
  return (
    <div className="access-row">
      <div className="access-text"><strong>{props.label}</strong><small>{props.hint}</small></div>
      <TriState label={`${props.group} ${props.label}`} value={props.value} onChange={props.onChange} disabled={props.disabled} caution={props.caution} />
    </div>
  );
}

// ---------- the typed settings ----------

function ScopedRows(props: {
  group: string; value: ScopedFour; onChange: (v: ScopedFour) => void; disabled: boolean;
  rows: { key: "read" | "update" | "write" | "delete"; label: string; hint: string; caution?: boolean }[];
  onlyLabel: string; onlyHint: string; listLabel: string; placeholder: string; check: (v: string) => string | null; max: number;
}) {
  const { value, onChange, disabled } = props;
  return (
    <>
      {props.rows.map(r => <AccessRow key={r.key} group={props.group} label={r.label} hint={r.hint} caution={r.caution} disabled={disabled} value={value[r.key]} onChange={m => onChange({ ...value, [r.key]: m })} />)}
      <Check checked={value.only} disabled={disabled} onChange={v => onChange({ ...value, only: v })}>{props.onlyLabel}</Check>
      {value.only && (
        <div className="scope">
          <p className="muted small">{props.onlyHint}</p>
          <ListEditor label={props.listLabel} values={value.names} onChange={names => onChange({ ...value, names })} check={props.check} placeholder={props.placeholder} addLabel={`Add ${props.listLabel.toLowerCase().replace(/s$/, "")}`} max={props.max} disabled={disabled} mono />
        </div>
      )}
    </>
  );
}

const FILE_VERBS: Record<Verb, { label: string; hint: string; caution: boolean }> = {
  read: { label: "Read", hint: "List a folder, see a file's details, read a file's text.", caution: false },
  create: { label: "Create", hint: "Make a new file or folder. Never replaces one that exists.", caution: true },
  write: { label: "Write", hint: "Replace the whole content of a file that exists.", caution: true },
  modify: { label: "Modify", hint: "Append, replace exact text, rename, or change permissions.", caution: true },
  delete: { label: "Delete", hint: "Remove a file or an empty folder. Never a whole tree.", caution: true },
};

function VerbGrid({ name, value, onChange, disabled }: { name: string; value: Verbs; onChange: (v: Verbs) => void; disabled: boolean }) {
  return (
    <div className="verb-grid">
      {VERB_NAMES.map(v => (
        <div key={v} className="verb">
          <span className="verb-name">{FILE_VERBS[v].label}</span>
          <TriState label={`${name} ${FILE_VERBS[v].label}`} value={value[v]} onChange={m => onChange({ ...value, [v]: m })} disabled={disabled} caution={FILE_VERBS[v].caution} />
        </div>
      ))}
    </div>
  );
}

const PROTECTED_WRITE = "/proc /sys /dev /boot, /etc/sudoers and sudoers.d, /etc/ssh, /etc/pam.d, /etc/passwd, shadow and group, /usr/local/sbin, the helper itself, and in the home folder .ssh, .kube, .docker, .gnupg, .aws, .netrc, .git-credentials and the shell start-up files (.bashrc, .profile, .zshrc and the like).";
const PROTECTED_READ = "/proc /sys /dev, /etc/shadow and sudoers, SSH host keys, and in the home folder .ssh, .kube, .docker, .gnupg, .aws, .netrc, .git-credentials, .pgpass, shell histories, gcloud and keyring folders.";

function FilesCard({ a, set, disabled }: { a: SshAccess; set: (a: SshAccess) => void; disabled: boolean }) {
  const files = a.files;
  const put = (next: Partial<SshAccess["files"]>) => set({ ...a, files: { ...files, ...next } });
  const setEntry = (i: number, e: FileEntry) => put({ entries: files.entries.map((x, j) => (j === i ? e : x)) });
  return (
    <>
      <p className="muted">Where an agent may read and change files on the host, as the SSH account. <code>~/</code> is that account's home folder. A path cannot climb out of where it starts, and links are never followed out of it.</p>
      <div className="file-entry general">
        <h4>Everywhere the account can reach</h4>
        <p className="muted small">The general setting. A specific path below can allow more, never less, than this.</p>
        <VerbGrid name="Files, everywhere" value={files.general} onChange={general => put({ general })} disabled={disabled} />
      </div>
      {files.entries.map((e, i) => {
        const problem = pathProblem(e.path.trim());
        const dup = !!e.path.trim() && files.entries.some((x, j) => j !== i && x.path.trim() === e.path.trim());
        return (
          <div key={i} className="file-entry">
            <div className="entry-path">
              <Field label={`Path ${i + 1}`} hint="Absolute, or ~/ for the home folder. It covers the path and everything under it." error={problem ?? (dup ? "This path is listed twice." : null)}>
                <input aria-label={`Path ${i + 1}`} className="mono" value={e.path} disabled={disabled} spellCheck={false} placeholder="~/notes or /srv/app/config" onChange={ev => setEntry(i, { ...e, path: ev.target.value })} />
              </Field>
              <button type="button" className="btn ghost small" disabled={disabled} aria-label={`Remove path ${i + 1}`} onClick={() => put({ entries: files.entries.filter((_, j) => j !== i) })}><Icon name="trash" size={14} /> Remove</button>
            </div>
            <VerbGrid name={`Files, path ${i + 1}`} value={e} onChange={v => setEntry(i, { ...e, ...v })} disabled={disabled} />
          </div>
        );
      })}
      <div className="row">
        <button type="button" className="btn secondary" disabled={disabled || files.entries.length >= LIMITS.entries} onClick={() => put({ entries: [...files.entries, { path: "", read: "allow", create: "off", write: "off", modify: "off", delete: "off" }] })}><Icon name="plus" size={16} /> Add a path</button>
      </div>

      <h4>Never touch</h4>
      <p className="muted small">These paths are refused whatever else is set, even by Allow everything. Each covers the path and everything under it.</p>
      <ListEditor label="Never-touch path" values={files.deny} onChange={deny => put({ deny })} check={pathProblem} placeholder="~/private" addLabel="Add a never-touch path" max={LIMITS.deny} disabled={disabled} mono />
      <Disclosure summary="Paths that are always protected">
        <p className="small"><strong>Never changed:</strong> {PROTECTED_WRITE}</p>
        <p className="small"><strong>Never read:</strong> {PROTECTED_READ}</p>
        <p className="muted small">No setting here removes these. The helper on the host checks them again, on the real path, after any links are resolved.</p>
      </Disclosure>
    </>
  );
}

function TypedSettings({ f, up, set }: { f: SshForm; up: <K extends keyof SshForm>(k: K, v: SshForm[K]) => void; set: (v: SshForm) => void }) {
  const a = f.access;
  const put = (next: Partial<SshAccess>) => up("access", { ...a, ...next });
  const typedOk = f.mode === "strict" && f.authentication === "key";
  const locked = !typedOk || a.allowEverything;
  const over = a.allowEverything;
  return (
    <>
      <h2 className="section-title">What the broker may look at and change</h2>
      <p className="muted">Each kind of action is <strong>Off</strong> (refused), <strong>Allow</strong> (runs at once for an agent you gave permission to) or <strong>Review</strong> (a person approves every single request here, even for an agent with full permission). Nothing is on until you switch it on.</p>
      {!typedOk && (
        <Callout tone="warn" title="These need Strict mode and key sign-in">
          They run through the reviewed helper on the host, which is only used in Strict mode, and over a key, not a password.
          <div className="row">
            {f.mode !== "strict" && <button type="button" className="btn secondary small" onClick={() => up("mode", "strict")}>Use Strict mode</button>}
            {f.authentication !== "key" && <button type="button" className="btn secondary small" onClick={() => up("authentication", "key")}>Use key sign-in</button>}
          </div>
        </Callout>
      )}

      <Section title="System resources" overridden={over} summary={summaryOf({ resources: a.resources }, ["resources"])}>
        <AccessRow group="System resources" label="Read" hint="CPU, memory, swap, disks, network counters, load and uptime. Read only; needs no root." value={a.resources} onChange={m => put({ resources: m })} disabled={locked} />
      </Section>

      <Section title="systemd" overridden={over} summary={summaryOf(a.systemd, ["read", "update", "write"])}>
        <AccessRow group="systemd" label="Read" hint="List units and timers, see a unit's status, read its journal lines." value={a.systemd.read} onChange={m => put({ systemd: { ...a.systemd, read: m } })} disabled={locked} />
        <AccessRow group="systemd" label="Update" hint="Start, stop, restart or reload a unit. ssh, sshd, dbus and systemd's own units are never touched." caution value={a.systemd.update} onChange={m => put({ systemd: { ...a.systemd, update: m } })} disabled={locked} />
        <AccessRow group="systemd" label="Write" hint="Enable, disable, mask or unmask a unit; reload systemd. Changes what runs at boot." caution value={a.systemd.write} onChange={m => put({ systemd: { ...a.systemd, write: m } })} disabled={locked} />
      </Section>

      <Section title="Docker" overridden={over} summary={summaryOf(a.docker, ["read", "update", "write", "delete"]) + (a.docker.only ? ` · ${a.docker.names.filter(n => n.trim()).length} container(s)` : "")}>
        <ScopedRows group="Docker" value={a.docker} onChange={docker => put({ docker })} disabled={locked}
          rows={[
            { key: "read", label: "Read", hint: "List containers and images, inspect, read logs and stats." },
            { key: "update", label: "Update", hint: "Start, stop, restart, pause or unpause a container.", caution: true },
            { key: "write", label: "Write", hint: "Pull an image, rename a container, set its restart policy.", caution: true },
            { key: "delete", label: "Delete", hint: "Remove a container or an image. Never forced.", caution: true },
          ]}
          onlyLabel="Allow only certain containers" onlyHint="An agent can name only these containers, and listings show only them. Names, not ids." listLabel="Containers" placeholder="web" check={containerProblem} max={LIMITS.containers} />
      </Section>

      <Section title="Kubernetes" overridden={over} summary={summaryOf(a.kubernetes, ["read", "update", "write", "delete"]) + (a.kubernetes.only ? ` · ${a.kubernetes.names.filter(n => n.trim()).length} namespace(s)` : "")}>
        <ScopedRows group="Kubernetes" value={a.kubernetes} onChange={kubernetes => put({ kubernetes })} disabled={locked}
          rows={[
            { key: "read", label: "Read", hint: "Get and describe objects, read pod logs, top, rollout status. Never Secrets or ConfigMaps." },
            { key: "update", label: "Update", hint: "Restart or scale a workload; cordon or uncordon a node.", caution: true },
            { key: "write", label: "Write", hint: "Roll a workload back, or change its container image.", caution: true },
            { key: "delete", label: "Delete", hint: "Delete a pod or a job. Never forced, never by selector.", caution: true },
          ]}
          onlyLabel="Allow only certain namespaces" onlyHint="An agent can use only these namespaces. Anything cluster-wide (nodes, all namespaces) is refused." listLabel="Namespaces" placeholder="web" check={namespaceProblem} max={LIMITS.namespaces} />
      </Section>

      <Section title="Files" overridden={over} summary={[summaryOf(a.files.general, VERB_NAMES), a.files.entries.length ? `${a.files.entries.length} path(s)` : ""].filter(Boolean).join(" · ")}>
        <FilesCard a={a} set={v => up("access", v)} disabled={locked} />
      </Section>

      <Disclosure summary="Where programs are on the host">
        <p className="muted small">Only if a program is not at the usual place. An absolute path; nothing else is used.</p>
        <div className="grid">
          {(["systemctl", "journalctl", "docker", "kubectl", "sudo"] as const).map(p => (
            <Field key={p} label={`Path of ${p}`} error={programProblem(a.programs[p])}>
              <input aria-label={`Path of ${p}`} className="mono" value={a.programs[p]} spellCheck={false} placeholder={{ systemctl: "/usr/bin/systemctl", journalctl: "/usr/bin/journalctl", docker: "/usr/bin/docker", kubectl: "/usr/local/bin/kubectl", sudo: "/usr/bin/sudo" }[p]}
                onChange={e => put({ programs: { ...a.programs, [p]: e.target.value } })} />
            </Field>
          ))}
        </div>
      </Disclosure>
      {typedOn(a) && typedOk && <p className="muted small">Systemd, Docker and Kubernetes actions run as root through <code>sudo</code> lines that the Host setup tab generates from exactly the classes you switched on.</p>}
    </>
  );
}

function AllowEverything({ f, up, set }: { f: SshForm; up: <K extends keyof SshForm>(k: K, v: SshForm[K]) => void; set: (v: SshForm) => void }) {
  const [asking, setAsking] = useState(false);
  const on = f.access.allowEverything;
  return (
    <Section title="Allow everything" tone="danger" summary={on ? "ON" : "off"}>
      <Callout tone="danger" title="The most dangerous setting in PirateBrig">
        Allow everything gives an agent that holds a permission on this connection full control of this machine: every action above, for every container, namespace and path, and every command, with nobody asked first. It overrides every checkbox and list above.
        It does not lift the blocked commands, the never-touch paths, the protected system paths or the helper's own limits. Raw shell still needs its own permission. In Standard mode it only lets every command run.
        Turn it on only for a machine you could rebuild from nothing.
      </Callout>
      {on ? (
        <div className="row"><Badge tone="bad">Allow everything is ON</Badge><button type="button" className="btn secondary" onClick={() => up("access", { ...f.access, allowEverything: false })}>Turn it off</button></div>
      ) : (
        <div className="row"><button type="button" className="btn danger" onClick={() => setAsking(true)}><Icon name="alert" size={16} /> Turn on Allow everything…</button></div>
      )}
      {asking && (
        <Confirm title="Allow everything on this machine?" confirmLabel="Allow everything" danger match="allow everything"
          onCancel={() => setAsking(false)} onConfirm={() => { set({ ...f, access: { ...f.access, allowEverything: true }, acknowledgeRisky: true }); setAsking(false); }}>
          <p><strong>This gives agents full control of the host.</strong> They will not need your approval for anything it can do, and the checkboxes and lists above will stop applying.</p>
          <p>The blocked commands, never-touch paths and protected system paths still apply. Saving also confirms that you understand allow rules can run anything.</p>
        </Confirm>
      )}
    </Section>
  );
}

// ---------- the form ----------

export function SshFields({ f, set, secret, setSecret, editing }: { f: SshForm; set: (v: SshForm) => void; secret: string; setSecret: (v: string) => void; editing: boolean }) {
  const act = useAction();
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const up = <K extends keyof SshForm>(k: K, v: SshForm[K]) => set({ ...f, [k]: v });
  const fetched = !!f.fetched && f.fetched === f.fingerprint.trim();
  const generating = !editing && f.authentication === "key" && f.keySource === "generate";
  return (
    <>
      <Section title="Connection">
        <div className="grid">
          <Field label="IP address" hint="An address, not a name, so nothing depends on DNS."><input aria-label="IP address" value={f.address} onChange={e => { up("address", e.target.value); setProbe(null); }} placeholder="192.168.1.20" /></Field>
          <Field label="SSH port"><input aria-label="SSH port" inputMode="numeric" value={f.port} onChange={e => up("port", e.target.value)} /></Field>
          <Field label="User on the host" hint={f.mode === "strict" ? "A dedicated account is best; the Host setup tab has your agent make it." : undefined}><input aria-label="User on the host" value={f.username} onChange={e => up("username", e.target.value)} /></Field>
          <Field label="Sign in with"><select aria-label="Sign in with" value={f.authentication} onChange={e => up("authentication", e.target.value as "key" | "password")}><option value="key">SSH key</option><option value="password">Password</option></select></Field>
        </div>

        {!editing && f.authentication === "key" && (
          <fieldset className="choice">
            <legend>The key</legend>
            <label className="check"><input type="radio" name="key-source" checked={f.keySource === "generate"} onChange={() => up("keySource", "generate")} /> <span><strong>PirateBrig makes the key (recommended).</strong> The private half is made inside the broker and never leaves it; you copy only the public half to the host.</span></label>
            <label className="check"><input type="radio" name="key-source" checked={f.keySource === "paste"} onChange={() => up("keySource", "paste")} /> <span>I have a private key to paste.</span></label>
          </fieldset>
        )}
        {generating
          ? <p className="muted small">After you create the connection, its Host setup tab shows the public key and the text that lets your own AI agent set the host up.</p>
          : (
            <Field label={f.authentication === "key" ? "Private key" : "Password"} hint={editing ? "Leave empty to keep the stored one. It is encrypted by the broker and never shown again. To have PirateBrig make a new key instead, use the Host setup tab." : "Encrypted by the broker and never shown again, here or to an agent."}>
              <textarea aria-label="Secret" className="secret" autoComplete="off" spellCheck={false} rows={4} value={secret} onChange={e => setSecret(e.target.value)} />
            </Field>
          )}

        <Field label="Mode" hint={f.mode === "strict" ? "A small reviewed program on the host runs each command directly, with no shell at all. Needed for everything under \"What the broker may look at and change\"." : "Each command is quoted word by word and handed to the account's login shell."}>
          <select aria-label="Mode" value={f.mode} onChange={e => up("mode", e.target.value as "standard" | "strict")}>
            <option value="standard">Standard: quoted command through the login shell</option>
            <option value="strict">Strict (recommended): the exec helper on the host, no shell</option>
          </select>
        </Field>
        {f.mode === "strict" && (
          <>
            <Field label="Helper path on the host" hint="Where the helper is installed. An absolute path."><input aria-label="Helper path on the host" value={f.helper} onChange={e => up("helper", e.target.value)} /></Field>
            <Callout tone="info">The helper is installed on the host by your own AI agent, from the steps on this connection's Host setup tab, or by you. The connection test reports whether it answers and whether it is the reviewed one. A host without the helper refuses every command.</Callout>
          </>
        )}
        {f.mode === "standard" && <p className="muted small">A login shell such as bash still reads its start-up files (~/.bashrc). A command allowed to write there can widen itself; strict mode avoids that.</p>}
      </Section>

      <Section title="Host identity" summary="The broker only talks to a host that proves it holds this key.">
        {probe && !probe.reachable && <Callout tone="warn">Nothing answered as SSH on {probe.address}:{probe.port}. Check the address and port, or enter the fingerprint by hand.</Callout>}
        <div className="row"><button type="button" className="btn secondary" disabled={act.busy || !f.address.trim()} onClick={() => act.run("Fetch host key", () => post<ProbeResult>("/connections/probe", { address: f.address.trim(), port: Number(f.port) || 22 }), r => { setProbe(r); if (r.fingerprint) set({ ...f, fingerprint: r.fingerprint, fetched: r.fingerprint, confirmed: false }); })}><Icon name="refresh" size={16} /> Fetch the key</button></div>
        <Field label="Host key fingerprint" hint="SHA256:… as printed by the host." error={f.fingerprint && !FINGERPRINT.test(f.fingerprint.trim()) ? "That is not a SHA256 fingerprint." : null}>
          <input aria-label="Host key fingerprint" value={f.fingerprint} onChange={e => set({ ...f, fingerprint: e.target.value, confirmed: false })} />
        </Field>
        {fetched && (
          <Callout tone="warn" title="Compare before you continue">
            This came from the network, so it proves nothing by itself. On the host run <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> and check it prints the same fingerprint.
            <Check checked={f.confirmed} onChange={v => up("confirmed", v)}>I compared it with what the host itself shows, and it matches</Check>
          </Callout>
        )}
      </Section>

      <TypedSettings f={f} up={up} set={set} />

      <Section title="Commands" overridden={f.access.allowEverything}>
        <p>Agents send a command as a list of words, never as shell text. Each word is quoted exactly, so <code>;</code>, <code>|</code>, <code>$()</code> and <code>*</code> inside a word do nothing. Patterns are matched against the whole command exactly as it will run.</p>
        <div className="grid">
          <RuleLines label="Allowed commands" hint="Matching commands run at once. Anything else needs your approval." value={f.allow} onChange={v => up("allow", v)} />
          <RuleLines label="Blocked commands" hint="Always refused, whatever else is granted, even an allow-all." value={f.deny} onChange={v => up("deny", v)} />
        </div>
        <Callout tone="info">Example allowed: <code>ls( -[la]+)? /var/log/[a-z.]+</code>, <code>systemctl status [a-z.-]+</code>. Example blocked: <code>rm .*</code>, <code>.*/etc/shadow.*</code>. The typed settings above cover most of what these were used for, with far less to get wrong.</Callout>
        <Callout tone="warn" title="Some programs run other programs">
          A rule that allows <code>sh</code>, <code>env</code>, <code>find</code>, <code>awk</code>, an editor, <code>git</code>, <code>sudo</code> or an interpreter allows anything, because those can be told to run something else. A pattern cannot make that safe. The broker names such rules when you save and asks you to confirm.
          <Check checked={f.acknowledgeRisky} onChange={v => up("acknowledgeRisky", v)}>I understand, allow rules that can run anything</Check>
        </Callout>
      </Section>

      <AllowEverything f={f} up={up} set={set} />
    </>
  );
}

// ---------- Host setup tab ----------

const MARKER = "=== THE HELPER FILE";

function copyText(text: string): Promise<boolean> {
  return navigator.clipboard.writeText(text).then(() => true, () => false);
}

/** The steps for the host, the public key and the status of the helper. Everything shown is public: the private key never leaves the broker. */
export function HostSetup({ connection, config, result, onTest, onChanged }: { connection: GatewayConnection; config: any; result: GatewayTest | null; onTest: () => void; onChanged: () => Promise<void> }) {
  const act = useAction();
  const strict = config?.mode === "strict";
  const setup = useLoad<SshSetupInfo | null>(`/gateway/connections/${connection.id}/ssh-setup`, d => d as SshSetupInfo, null, strict);
  const [copied, setCopied] = useState<"ok" | "failed" | null>(null);
  const [replacing, setReplacing] = useState(false);

  if (!strict) {
    return (
      <Section title="Host setup">
        <Callout tone="info">Host setup is for connections in Strict mode, where a small reviewed helper on the host runs everything. Change the Mode in Settings, then come back here.</Callout>
      </Section>
    );
  }
  if (setup.error) return <Callout tone="danger">{setup.error}</Callout>;
  const s = setup.data;
  if (!s) return <p>Loading…</p>;

  const marker = s.instructions.indexOf(MARKER);
  const readable = marker > 0 ? s.instructions.slice(0, marker) : s.instructions;
  const copy = async () => { setCopied((await copyText(s.instructions)) ? "ok" : "failed"); setTimeout(() => setCopied(null), 2500); };
  const reviewed = result?.helperReviewed;

  return (
    <>
      <Section title="Where this host stands">
        {!result ? <p className="muted">Not tested in this session. A test connects, checks the host's identity, runs the helper and reports whether it is the reviewed one. It changes nothing.</p> : (
          <ul className="checklist">
            <li className={result.hostKey === "verified" ? "done" : "failed"}><Icon name={result.hostKey === "verified" ? "check" : "alert"} size={16} /> <strong>Host</strong> <span>{result.hostKey === "verified" ? "reachable, host key matches" : (result.reason ?? "not reached")}</span></li>
            <li className={result.authenticated ? "done" : "failed"}><Icon name={result.authenticated ? "check" : "alert"} size={16} /> <strong>Key accepted</strong> <span>{result.authenticated ? "yes" : "no: the public key below is not installed yet"}</span></li>
            <li className={reviewed === "matches" ? "done" : "failed"}><Icon name={reviewed === "matches" ? "check" : "alert"} size={16} /> <strong>Helper</strong> <span>{{ matches: `the reviewed helper (${s.helper.version})`, differs: "a different helper than the reviewed one", older: "an older helper: install the one in the instructions", unknown: "not found or did not answer" }[reviewed ?? "unknown"]}</span></li>
            {result.typedOperations && <li className={result.typedOperations === "ready" ? "done" : "failed"}><Icon name={result.typedOperations === "ready" ? "check" : "alert"} size={16} /> <strong>Typed actions</strong> <span>{result.typedOperations === "ready" ? "ready" : "not ready until the helper matches"}</span></li>}
          </ul>
        )}
        <div className="row"><button type="button" className="btn secondary" disabled={act.busy} onClick={onTest}><Icon name="refresh" size={16} /> Test now</button></div>
      </Section>

      <Section title="1. Give your AI agent the instructions">
        <p>Open your own AI agent, the one that can log in to <code>{config.address}</code> as an administrator, paste what you copy here, and tell it to go step by step. It will show you its plan and wait for your yes before it changes anything. PirateBrig does not log in to the host with a privileged account and never installs anything itself.</p>
        <div className="row wrap">
          <button type="button" className="btn primary" onClick={copy}><Icon name="copy" size={16} /> Copy instructions for my agent</button>
          {copied === "ok" && <span className="ok-text" role="status">Copied.</span>}
          {copied === "failed" && <span className="error" role="status">Your browser would not copy. Open "Read what the agent will be told" and select the text.</span>}
        </div>
        <p className="muted small">The text holds the steps, the hard rules the agent must follow, the public key, the helper program ({s.helper.bytes.toLocaleString()} bytes, digest <code>{s.helper.sha256.slice(0, 16)}…</code>) and what to report back. It holds no password and no private key.</p>
        <Disclosure summary="Read what the agent will be told"><pre className="instructions" aria-label="Instructions for the agent">{readable}</pre><p className="muted small">The helper program follows this text in the copied version, between two marker lines.</p></Disclosure>
        <p>When the agent reports back, compare the host key fingerprints it lists with the one saved for this connection: <code>{config.fingerprint}</code>. Then press Test now.</p>
      </Section>

      <Section title="2. The public key">
        {s.publicKey ? (
          <>
            <p>This is the key PirateBrig signs in with. It is public: it can only be used to check a signature, not to make one.</p>
            <Snippet title="Public key" where="a line for the account's key file" text={s.publicKey.authorizedKey} />
            <p>Fingerprint: <code>{s.publicKey.fingerprint}</code></p>
          </>
        ) : <Callout tone="warn">PirateBrig cannot read a public key from the stored private key (it may be protected by a passphrase). Replace it with a key PirateBrig makes, below.</Callout>}
        <div className="row"><button type="button" className="btn secondary" disabled={act.busy} onClick={() => setReplacing(true)}>Replace the key pair…</button></div>
        {replacing && (
          <Confirm title="Replace the key pair?" confirmLabel="Make a new key" danger match={connection.id} busy={act.busy} onCancel={() => setReplacing(false)}
            onConfirm={() => act.run("Make a new key", () => post(`/gateway/connections/${connection.id}`, { generateKey: true }), async () => { setReplacing(false); await onChanged(); await setup.reload(); })}>
            <p>PirateBrig makes a new key pair and forgets the old one. The host still holds the old public key, so this connection cannot sign in until the new public key is installed there (give your agent the new instructions).</p>
          </Confirm>
        )}
      </Section>

      <Section title="3. Doing it by hand instead">
        <Disclosure summary="Show the pieces">
          <p className="small">What the account may do on the host, as three small files. These are the same ones the instructions contain.</p>
          <Snippet title="Key file" where={`${s.account}'s key file, owned by root`} text={s.keyFile || "(no public key yet)"} />
          <Snippet title="sshd settings" where="one file for this account only" text={s.sshdDropIn} />
          {s.sudoers.needed
            ? <Snippet title="sudoers" where="what the account may run as root, checked with visudo -cf before it goes in place" text={s.sudoers.file} />
            : <p className="muted small">No root commands are needed for what is switched on, so there is no sudoers file.</p>}
          {s.kubernetesRbac && <Snippet title="Kubernetes rights" where="applied with kubectl by an administrator of the cluster" text={s.kubernetesRbac} language="yaml" />}
          <p className="muted small">The helper program itself is in the copied instructions, with its digest. Install it owned by root, mode 0755, at <code>{s.helper.path}</code>.</p>
        </Disclosure>
      </Section>
      {act.running && <Spinner label={act.running} />}
    </>
  );
}
