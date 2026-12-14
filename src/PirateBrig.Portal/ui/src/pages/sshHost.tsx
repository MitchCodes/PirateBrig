// The settings of an SSH connection and its Host setup tab: what the broker may look at and change on a Linux host, and the text the
// owner's own AI agent follows to set the host up (ADR 043 to 047). The broker checks every setting again; nothing here is a boundary.
import { useState, type ReactNode } from "react";
import { LOGIN_SHELL_WORDS, FINGERPRINT, post, sshConfig, sshFormFrom, type GatewayConnection, type GatewayTest, type ProbeResult, type SshForm, type SshSetupInfo } from "../api";
import {
  CLASS_TITLES, LIMITS, VERB_NAMES, allowViaShell, classOn, classTouched, containerProblem, namespaceProblem, pathProblem, programProblem, summaryOf, typedOn, withoutClass,
  type Mode, type ScopedFour, type ShellClass, type SshAccess, type Verb, type Verbs, type FileEntry,
} from "../sshAccess";
import { Badge, Callout, Check, Confirm, Disclosure, Field, Icon, ListEditor, Snippet, Spinner, TriState, useAction, useLoad, useSectionOpen } from "../ui";

// ---------- small pieces ----------

export function RuleLines({ label, hint, value, onChange, placeholder = "one pattern per line" }: { label: string; hint: string; value: string; onChange: (v: string) => void; placeholder?: string }) {
  return (
    <Field label={label} hint={hint}>
      <textarea aria-label={label} className="rules" rows={5} spellCheck={false} value={value} onChange={e => onChange(e.target.value)} placeholder={placeholder} />
    </Field>
  );
}

type SectionProps = { title: string; summary?: string; tone?: "danger"; overridden?: boolean; children: ReactNode; id?: string; action?: ReactNode };

/** One group of settings: a title, what is switched on in a few words, and a ribbon when something else overrides it. */
function Section(props: SectionProps) {
  return (
    <section className={"subcard" + (props.tone ? " " + props.tone : "") + (props.overridden ? " is-overridden" : "")} aria-label={props.title} id={props.id}>
      <header className="subcard-head">
        <h3>{props.title}</h3>
        {props.overridden ? <Badge tone="bad">Overridden by Allow everything</Badge> : props.summary && <span className="muted small">{props.summary}</span>}
        {props.action && <span className="head-actions">{props.action}</span>}
      </header>
      {props.children}
    </section>
  );
}

/**
 * A section that folds. The body stays in the page when it is closed (what was typed in it is not lost, and it is still saved); only its
 * first state is decided by the settings, so a section with something switched on starts open.
 */
function FoldingSection(props: SectionProps & { startsOpen: boolean }) {
  const { open, toggle, bodyId } = useSectionOpen(props.startsOpen);
  return (
    <section className={"subcard" + (props.tone ? " " + props.tone : "") + (props.overridden ? " is-overridden" : "") + (open ? "" : " folded")} aria-label={props.title} id={props.id}>
      <header className="subcard-head">
        <h3><button type="button" className="fold" aria-expanded={open} aria-controls={bodyId} onClick={toggle}><Icon name="chevron" size={14} />{props.title}</button></h3>
        {props.overridden ? <Badge tone="bad">Overridden by Allow everything</Badge> : props.summary && <span className="muted small">{props.summary}</span>}
        {props.action && <span className="head-actions">{props.action}</span>}
      </header>
      <div className="subcard-body" id={bodyId} hidden={!open}>{props.children}</div>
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

function FilesCard({ a, set, disabled, helper }: { a: SshAccess; set: (a: SshAccess) => void; disabled: boolean; helper: boolean }) {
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
        <p className="muted small">No setting here removes these. The broker checks them again on the real path, after links are resolved{helper ? ", and so does the helper on the host" : ""}.</p>
      </Disclosure>
    </>
  );
}

const viaWords = (f: SshForm) => (f.authentication === "password" ? "password" : "login shell");
const allowLabel = (f: SshForm) => (f.authentication === "password" ? "Allow through password" : "Allow through the login shell");

/** What the owner is told before a section is allowed without the reviewed helper. Every one says it is less secure, and Files says what else is different. */
function ShellDialog({ cls, f, onCancel, onConfirm }: { cls: ShellClass; f: SshForm; onCancel: () => void; onConfirm: () => void }) {
  const files = cls === "files";
  return (
    <Confirm title={`Allow ${CLASS_TITLES[cls]} without the helper?`} confirmLabel={allowLabel(f)} danger match={files ? "allow files" : undefined} onCancel={onCancel} onConfirm={onConfirm}>
      <p><strong>This is less secure than the reviewed helper.</strong></p>
      <p>PirateBrig will run fixed, quoted commands through the login shell of {f.username.trim() ? <code>{f.username.trim()}</code> : "the account"}, signing in with {f.authentication === "password" ? "its password" : "its key"}. An agent never sends shell text, and every request is still checked against the settings you make here.</p>
      <p>Nothing on the host confines that account to those commands. Whoever holds this connection's sign-in can run anything the account can, and the account's own start-up files (such as <code>~/.bashrc</code>) run first. Only PirateBrig's own checks stand between an agent and the account.</p>
      {cls === "resources"
        ? <p>This section only reads counters from the host and needs no root.</p>
        : files
          ? (
            <>
              <p><strong>Files are the riskiest part.</strong> PirateBrig checks a path and then acts on it. Without a file the broker holds open, a person or program on the host that can swap a folder in that moment can redirect one action. The reviewed helper does not have this weakness.</p>
              <p>All five actions are available this way: read, create, replace, modify and delete. Text only, and what is written or changed is limited to 6 KiB at a time. The paths PirateBrig never touches still apply.</p>
            </>
          )
          : <p>A change that needs root runs with <code>sudo</code> without a password, and only where you add the sudoers lines that the Host setup tab writes for what you switched on. The password is never given to <code>sudo</code>.</p>}
    </Confirm>
  );
}

function TypedSettings({ f, up, set }: { f: SshForm; up: <K extends keyof SshForm>(k: K, v: SshForm[K]) => void; set: (v: SshForm) => void }) {
  const a = f.access;
  const put = (next: Partial<SshAccess>) => up("access", { ...a, ...next });
  const [asking, setAsking] = useState<ShellClass | null>(null);
  const strict = f.mode === "strict";
  const keyOk = f.authentication === "key";
  const over = a.allowEverything;
  /** Through the helper a key is needed; through the login shell each section has to be allowed on its own. */
  const usable = (cls: ShellClass) => (strict ? keyOk : a.viaShell.includes(cls));
  const locked = (cls: ShellClass) => !usable(cls) || over;
  /** The control in a section's header: how this section reaches the host. */
  const gate = (cls: ShellClass): ReactNode => {
    if (strict) return null;
    if (a.viaShell.includes(cls)) {
      return (
        <>
          <Badge tone="warn">through the {viaWords(f)}</Badge>
          <button type="button" className="btn ghost small" aria-label={`Stop and switch off ${CLASS_TITLES[cls]}`} onClick={() => up("access", withoutClass(a, cls))}>Stop and switch off</button>
        </>
      );
    }
    return <button type="button" className="btn secondary small" aria-label={`${allowLabel(f)} (${CLASS_TITLES[cls]})`} onClick={() => setAsking(cls)}>{allowLabel(f)}</button>;
  };
  const off = (cls: ShellClass) => !strict && !a.viaShell.includes(cls) && (
    <p className="muted small">{classOn(a, cls) ? "These settings are on, but this section is not allowed without the helper yet: press the button above, or use the reviewed helper." : `Off. Press "${allowLabel(f)}" to use this section without the reviewed helper, or use the reviewed helper.`}</p>
  );
  const section = (cls: ShellClass, summary: string, body: ReactNode) => (
    <FoldingSection title={CLASS_TITLES[cls]} overridden={over} summary={summary} startsOpen={classTouched(a, cls)} action={gate(cls)}>
      {off(cls)}
      {body}
    </FoldingSection>
  );
  return (
    <>
      <h2 className="section-title">What the broker may look at and change</h2>
      <p className="muted">Each kind of action is <strong>Off</strong> (refused), <strong>Allow</strong> (runs at once for an agent you gave permission to) or <strong>Review</strong> (a person approves every single request here, even for an agent with full permission). Nothing is on until you switch it on.</p>
      {strict && !keyOk && (
        <Callout tone="warn" title="The reviewed helper needs key sign-in">
          The helper sits behind a forced command that only a key can be limited to, so a password cannot be used with it. Choose "SSH key" under "Sign in with", or use the login shell and allow each section below.
        </Callout>
      )}
      {!strict && (
        <Callout tone="info" title="Without the helper, each section is its own choice">
          Every section below is off until you allow it through the {viaWords(f)}. That is less secure than the reviewed helper, and each button says why before it does anything.
        </Callout>
      )}

      {section("resources", summaryOf({ resources: a.resources }, ["resources"]),
        <AccessRow group="System resources" label="Read" hint="CPU, memory, swap, disks, network counters, load and uptime. Read only; needs no root." value={a.resources} onChange={m => put({ resources: m })} disabled={locked("resources")} />)}

      {section("systemd", summaryOf(a.systemd, ["read", "update", "write"]), (
        <>
          <AccessRow group="systemd" label="Read" hint="List units and timers, see a unit's status, read its journal lines." value={a.systemd.read} onChange={m => put({ systemd: { ...a.systemd, read: m } })} disabled={locked("systemd")} />
          <AccessRow group="systemd" label="Update" hint="Start, stop, restart or reload a unit. ssh, sshd, dbus and systemd's own units are never touched." caution value={a.systemd.update} onChange={m => put({ systemd: { ...a.systemd, update: m } })} disabled={locked("systemd")} />
          <AccessRow group="systemd" label="Write" hint="Enable, disable, mask or unmask a unit; reload systemd. Changes what runs at boot." caution value={a.systemd.write} onChange={m => put({ systemd: { ...a.systemd, write: m } })} disabled={locked("systemd")} />
        </>
      ))}

      {section("docker", summaryOf(a.docker, ["read", "update", "write", "delete"]) + (a.docker.only ? ` · ${a.docker.names.filter(n => n.trim()).length} container(s)` : ""),
        <ScopedRows group="Docker" value={a.docker} onChange={docker => put({ docker })} disabled={locked("docker")}
          rows={[
            { key: "read", label: "Read", hint: "List containers and images, inspect, read logs and stats." },
            { key: "update", label: "Update", hint: "Start, stop, restart, pause or unpause a container.", caution: true },
            { key: "write", label: "Write", hint: "Pull an image, rename a container, set its restart policy.", caution: true },
            { key: "delete", label: "Delete", hint: "Remove a container or an image. Never forced.", caution: true },
          ]}
          onlyLabel="Allow only certain containers" onlyHint="An agent can name only these containers, and listings show only them. Names, not ids." listLabel="Containers" placeholder="web" check={containerProblem} max={LIMITS.containers} />)}

      {section("kubernetes", summaryOf(a.kubernetes, ["read", "update", "write", "delete"]) + (a.kubernetes.only ? ` · ${a.kubernetes.names.filter(n => n.trim()).length} namespace(s)` : ""),
        <ScopedRows group="Kubernetes" value={a.kubernetes} onChange={kubernetes => put({ kubernetes })} disabled={locked("kubernetes")}
          rows={[
            { key: "read", label: "Read", hint: "Get and describe objects, read pod logs, top, rollout status. Never Secrets or ConfigMaps." },
            { key: "update", label: "Update", hint: "Restart or scale a workload; cordon or uncordon a node.", caution: true },
            { key: "write", label: "Write", hint: "Roll a workload back, or change its container image.", caution: true },
            { key: "delete", label: "Delete", hint: "Delete a pod or a job. Never forced, never by selector.", caution: true },
          ]}
          onlyLabel="Allow only certain namespaces" onlyHint="An agent can use only these namespaces. Anything cluster-wide (nodes, all namespaces) is refused." listLabel="Namespaces" placeholder="web" check={namespaceProblem} max={LIMITS.namespaces} />)}

      {section("files", [summaryOf(a.files.general, VERB_NAMES), a.files.entries.length ? `${a.files.entries.length} path(s)` : ""].filter(Boolean).join(" · "),
        <>
          {!strict && a.viaShell.includes("files") && <Callout tone="warn" title="Files without the helper">Content is limited to 6 KiB per write, text only. A path is checked and then used, with a small window between the two that the reviewed helper does not have.</Callout>}
          <FilesCard a={a} set={v => up("access", v)} disabled={locked("files")} helper={strict} />
        </>)}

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
      {typedOn(a) && <p className="muted small">Systemd, Docker and Kubernetes changes run as root through <code>sudo</code> lines that the Host setup tab generates from exactly the sections you switched on.</p>}
      {asking && <ShellDialog cls={asking} f={f} onCancel={() => setAsking(null)} onConfirm={() => { set({ ...f, access: allowViaShell(a, asking) }); setAsking(null); }} />}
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
        It does not lift the blocked commands, the never-touch paths, the protected system paths or the helper's own limits. Raw shell still needs its own permission. Without the helper it reaches only the sections you allowed through the login shell, and it lets every command run.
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

export function SshFields({ f, set, secret, setSecret, editing, stage }: { stage?: number; f: SshForm; set: (v: SshForm) => void; secret: string; setSecret: (v: string) => void; editing: boolean }) {
  const act = useAction();
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const up = <K extends keyof SshForm>(k: K, v: SshForm[K]) => set({ ...f, [k]: v });
  const fetched = !!f.fetched && f.fetched === f.fingerprint.trim();
  const generating = !editing && f.authentication === "key" && f.keySource === "generate";
  /** The helper is reached over a key only and is never combined with the login shell; the login shell keeps whatever sign-in was chosen. */
  const chooseHelper = () => set({ ...f, mode: "strict", authentication: editing ? f.authentication : "key", access: { ...f.access, viaShell: [] } });
  const chooseShell = () => set({ ...f, mode: "standard" });
  return (
    <div className="ssh-fields" data-staged={stage !== undefined ? "true" : undefined}>
      <div hidden={stage !== undefined && stage !== 0}><Section title="Connection">
        <div className="grid">
          <Field label="IP address" hint="An address, not a name, so nothing depends on DNS."><input aria-label="IP address" value={f.address} onChange={e => { up("address", e.target.value); setProbe(null); }} placeholder="192.168.1.20" /></Field>
          <Field label="SSH port"><input aria-label="SSH port" inputMode="numeric" value={f.port} onChange={e => up("port", e.target.value)} /></Field>
          <Field label="User on the host" hint="A dedicated account is best; the Host setup tab has your agent make it."><input aria-label="User on the host" value={f.username} onChange={e => up("username", e.target.value)} /></Field>
        </div></Section></div>
        <div hidden={stage !== undefined && stage !== 1}><Section title="Authentication"><div className="grid">
          <Field label="Sign in with" hint={f.mode === "strict" && !editing ? "The reviewed helper is reached only over a key." : undefined}><select aria-label="Sign in with" value={f.authentication} disabled={f.mode === "strict" && !editing} onChange={e => up("authentication", e.target.value as "key" | "password")}><option value="key">SSH key</option><option value="password">Password</option></select></Field>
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

      </Section></div>
      <div hidden={stage !== undefined && stage !== 2}><Section title="Access method">
        <fieldset className="choice transport" role="radiogroup" aria-label="How will PirateBrig reach this host?">
          <legend>How will PirateBrig reach this host?</legend>
          <label className="check"><input type="radio" name="transport" checked={f.mode === "strict"} onChange={() => chooseHelper()} /> <span><strong>Reviewed helper (recommended).</strong> A small reviewed program on the host runs each typed action directly, with no shell at all, and the account can do nothing else. It needs a key and a one-time setup that your own AI agent does from the Host setup tab.</span></label>
          <label className="check"><input type="radio" name="transport" checked={f.mode !== "strict"} onChange={() => chooseShell()} /> <span><strong>Login shell.</strong> No helper. Each command is quoted word by word and handed to the account's login shell, and each section below is allowed on its own. That works with a password or a key, and is less secure: nothing on the host confines the account.</span></label>
        </fieldset>
        {f.mode === "strict" && (
          <>
            <Field label="Helper path on the host" hint="Where the helper is installed. An absolute path."><input aria-label="Helper path on the host" value={f.helper} onChange={e => up("helper", e.target.value)} /></Field>
            <Callout tone="info">The helper is installed on the host by your own AI agent, from the steps on this connection's Host setup tab, or by you. The connection test reports whether it answers and whether it is the reviewed one. A host without the helper refuses every command.</Callout>
          </>
        )}
        {f.mode !== "strict" && <p className="muted small">A login shell such as bash still reads its start-up files (~/.bashrc) before each command, and an account that can write there can change what runs. The reviewed helper avoids that.</p>}
      </Section>

      </div><div hidden={stage !== undefined && stage !== 0}><Section title="Host identity" summary="The broker only talks to a host that proves it holds this key.">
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

      </div><div hidden={stage !== undefined && stage !== 2}><TypedSettings f={f} up={up} set={set} />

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

      <AllowEverything f={f} up={up} set={set} /></div>
    </div>
  );
}

// ---------- Host setup tab ----------

const MARKER = "=== THE HELPER FILE";

function copyText(text: string): Promise<boolean> {
  return navigator.clipboard.writeText(text).then(() => true, () => false);
}

const HELPER_WORDS = { matches: "the reviewed helper", differs: "a different helper than the reviewed one", older: "an older helper: install the one in the instructions", unknown: "not found or did not answer" } as const;

function Item({ ok, label, children }: { ok: boolean; label: string; children: ReactNode }) {
  return <li className={ok ? "done" : "failed"}><Icon name={ok ? "check" : "alert"} size={16} /> <strong>{label}</strong> <span>{children}</span></li>;
}

/** The steps for the host, the public key and the status of the host. Everything shown is public: the private key and the password never leave the broker. */
export function HostSetup({ connection, config, result, onTest, onChanged }: { connection: GatewayConnection; config: any; result: GatewayTest | null; onTest: () => void; onChanged: () => Promise<void> }) {
  const act = useAction();
  const helper = config?.mode === "strict";
  const shell = !helper && Array.isArray(config?.viaShell) && config.viaShell.length > 0;
  const password = config?.authentication === "password";
  const setup = useLoad<SshSetupInfo | null>(`/gateway/connections/${connection.id}/ssh-setup`, d => d as SshSetupInfo, null, helper || shell);
  const [copied, setCopied] = useState<"ok" | "failed" | null>(null);
  const [replacing, setReplacing] = useState(false);

  if (!helper && !shell) {
    return (
      <Section title="Host setup">
        <Callout tone="info">Host setup is for a connection that reaches the host with the reviewed helper or through the login shell. In Settings, choose the reviewed helper, or choose the login shell and allow at least one section, save, and come back here.</Callout>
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
  const hostOk = result?.hostKey === "verified";
  const makeKey = () => act.run("Make a new key", () => post(`/gateway/connections/${connection.id}`, password
    ? { config: sshConfig({ ...sshFormFrom(config), authentication: "key" }), generateKey: true }
    : { generateKey: true }), async () => { setReplacing(false); await onChanged(); await setup.reload(); });

  return (
    <>
      <Section title="Where this host stands">
        {!result ? <p className="muted">Not tested in this session. A test connects, checks the host's identity and signs in, then {helper ? "runs the helper and reports whether it is the reviewed one" : "sends a test word through the login shell and looks for the programs your settings need"}. It changes nothing.</p> : (
          <ul className="checklist">
            <Item ok={hostOk} label="Host">{hostOk ? "reachable, host key matches" : (result.reason ?? "not reached")}</Item>
            <Item ok={!!result.authenticated} label={password ? "Password accepted" : "Key accepted"}>{result.authenticated ? "yes" : password ? "no: the account's password on the host is not the one stored here" : "no: the public key below is not installed yet"}</Item>
            {helper && s.helper && <Item ok={reviewed === "matches"} label="Helper">{reviewed === "matches" ? `the reviewed helper (${s.helper.version})` : HELPER_WORDS[reviewed ?? "unknown"]}</Item>}
            {!helper && result.shell && <Item ok={result.shell !== "unknown"} label="Login shell">{LOGIN_SHELL_WORDS[result.shell]}</Item>}
            {shell && (
              <>
                <Item ok={result.quoting === "exact"} label="Quoting">{result.quoting === "exact" ? "a test word reaches a program on the host unchanged" : "a test word came back changed, so quoting cannot be relied on"}</Item>
                <Item ok={result.framing === "ok"} label="Command frame">{result.framing === "ok" ? "answers come back in the frame PirateBrig expects" : "the answer could not be read back; typed actions cannot be used"}</Item>
                {result.shellNoise && <li className="done"><Icon name="alert" size={16} /> <strong>Start-up output</strong> <span>the account's start-up files print text before each command. PirateBrig ignores it, but a quieter account is safer.</span></li>}
                {result.shellTools && <Item ok={result.shellTools.missing.length === 0} label="Programs">{result.shellTools.missing.length === 0 ? "all that your settings need are on the host" : "not found: " + result.shellTools.missing.join(", ")}</Item>}
              </>
            )}
            {result.typedOperations && <Item ok={result.typedOperations === "ready"} label="Typed actions">{result.typedOperations === "ready" ? "ready" : helper ? "not ready until the helper matches" : (result.reason ?? "not ready")}</Item>}
          </ul>
        )}
        <div className="row"><button type="button" className="btn secondary" disabled={act.busy} onClick={onTest}><Icon name="refresh" size={16} /> Test now</button></div>
      </Section>

      <Section title="1. Give your AI agent the instructions">
        <p>Open your own AI agent, the one that can log in to <code>{config.address}</code> as an administrator, paste what you copy here, and tell it to go step by step. It will show you its plan and wait for your yes before it changes anything. PirateBrig does not log in to the host with a privileged account and never installs anything itself.</p>
        {!helper && <Callout tone="warn" title="No helper, so nothing limits the account">These steps make an account for PirateBrig and, only for what you allowed, the <code>sudo</code> lines it needs. They cannot restrict that account to PirateBrig's commands, because there is no helper to do it. {password ? "Your agent never asks for or types the account's password: you set it yourself on the host and store the same one in this connection." : "The account keeps its normal login shell."}</Callout>}
        <div className="row wrap">
          <button type="button" className="btn primary" onClick={copy}><Icon name="copy" size={16} /> Copy instructions for my agent</button>
          {copied === "ok" && <span className="ok-text" role="status">Copied.</span>}
          {copied === "failed" && <span className="error" role="status">Your browser would not copy. Open "Read what the agent will be told" and select the text.</span>}
        </div>
        <p className="muted small">The text holds the steps, the hard rules the agent must follow, {s.publicKey ? "the public key, " : ""}{helper && s.helper ? <>the helper program ({s.helper.bytes.toLocaleString()} bytes, digest <code>{s.helper.sha256.slice(0, 16)}…</code>) </> : null}and what to report back. It holds no password and no private key.</p>
        <Disclosure summary="Read what the agent will be told"><pre className="instructions" aria-label="Instructions for the agent">{readable}</pre>{helper && <p className="muted small">The helper program follows this text in the copied version, between two marker lines.</p>}</Disclosure>
        <p>When the agent reports back, compare the host key fingerprints it lists with the one saved for this connection: <code>{config.fingerprint}</code>. Then press Test now.</p>
      </Section>

      <Section title={password ? "2. The password" : "2. The public key"}>
        {s.publicKey ? (
          <>
            <p>This is the key PirateBrig signs in with. It is public: it can only be used to check a signature, not to make one.</p>
            <Snippet title="Public key" where="a line for the account's key file" text={s.publicKey.authorizedKey} />
            <p>Fingerprint: <code>{s.publicKey.fingerprint}</code></p>
          </>
        ) : password ? (
          <>
            <p>This connection signs in with the account's password, which you set on the host yourself. PirateBrig keeps it encrypted and never shows it again, here or to an agent, and never gives it to <code>sudo</code>.</p>
            <p className="muted small">If you would rather not rely on a password, PirateBrig can make a key pair instead. The private half stays in the broker; you install the public half on the host.</p>
          </>
        ) : <Callout tone="warn">PirateBrig cannot read a public key from the stored private key (it may be protected by a passphrase). Replace it with a key PirateBrig makes, below.</Callout>}
        <div className="row"><button type="button" className="btn secondary" disabled={act.busy} onClick={() => setReplacing(true)}>{password ? "Switch to a PirateBrig-made key…" : "Replace the key pair…"}</button></div>
        {replacing && (
          <Confirm title={password ? "Switch to a PirateBrig-made key?" : "Replace the key pair?"} confirmLabel="Make a new key" danger match={connection.id} busy={act.busy} onCancel={() => setReplacing(false)} onConfirm={makeKey}>
            {password
              ? <p>PirateBrig makes a key pair, keeps the private half, forgets the stored password and signs in with the key from now on. The host must hold the new public key before this connection works again (give your agent the new instructions).</p>
              : <p>PirateBrig makes a new key pair and forgets the old one. The host still holds the old public key, so this connection cannot sign in until the new public key is installed there (give your agent the new instructions).</p>}
          </Confirm>
        )}
      </Section>

      <Section title="3. Doing it by hand instead">
        <Disclosure summary="Show the pieces">
          <p className="small">What the account may do on the host, as small files. These are the same ones the instructions contain.</p>
          {s.keyFile && <Snippet title="Key file" where={`${s.account}'s key file, owned by root`} text={s.keyFile} />}
          {s.sshdDropIn && <Snippet title="sshd settings" where="one file for this account only" text={s.sshdDropIn} />}
          {s.sudoers.needed
            ? <Snippet title="sudoers" where="what the account may run as root, checked with visudo -cf before it goes in place" text={s.sudoers.file} />
            : <p className="muted small">No root commands are needed for what is switched on, so there is no sudoers file.</p>}
          {s.kubernetesRbac && <Snippet title="Kubernetes rights" where="applied with kubectl by an administrator of the cluster" text={s.kubernetesRbac} language="yaml" />}
          {helper && s.helper && <p className="muted small">The helper program itself is in the copied instructions, with its digest. Install it owned by root, mode 0755, at <code>{s.helper.path}</code>.</p>}
        </Disclosure>
      </Section>
      {act.running && <Spinner label={act.running} />}
    </>
  );
}
