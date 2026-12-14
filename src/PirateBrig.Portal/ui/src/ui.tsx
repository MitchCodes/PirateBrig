// Shared building blocks: icons, layout pieces, form fields, feedback, and the small hooks the pages use.
import { Children, cloneElement, isValidElement, createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode, type ReactElement } from "react";
import { describe, get, type ApiResult } from "./api";

// ---------- icons (inline, stroke follows text colour) ----------

const PATHS: Record<string, string> = {
  home: "M3 11l9-8 9 8M5 10v10h14V10",
  plug: "M9 2v6M15 2v6M6 8h12v4a6 6 0 01-12 0zM12 18v4",
  key: "M15 7a4 4 0 11-3.9 5H8v3H5v3H2v-3l7.1-7.1A4 4 0 0115 7z",
  users: "M16 20v-1a4 4 0 00-4-4H6a4 4 0 00-4 4v1M9 11a4 4 0 100-8 4 4 0 000 8M22 20v-1a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8",
  bot: "M12 2v4M5 6h14a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2V8a2 2 0 012-2zM9 12v2M15 12v2",
  check: "M20 6L9 17l-5-5",
  clock: "M12 22a10 10 0 100-20 10 10 0 000 20zM12 6v6l4 2",
  list: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
  gear: "M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-2.9 1.2V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-2.9-1.2l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00-1.2-2.9H3a2 2 0 110-4h.1a1.7 1.7 0 001.2-2.9l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 002.9-1.2V3a2 2 0 114 0v.1a1.7 1.7 0 002.9 1.2l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 001.2 2.9H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z",
  plus: "M12 5v14M5 12h14",
  refresh: "M21 12a9 9 0 11-3-6.7L21 8M21 3v5h-5",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  trash: "M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14",
  shield: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
  alert: "M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z",
  server: "M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01",
  box: "M21 8l-9-5-9 5v8l9 5 9-5zM3 8l9 5 9-5M12 13v8",
  flask: "M9 3h6M10 3v6l-5 9a2 2 0 002 3h10a2 2 0 002-3l-5-9V3",
  chevron: "M9 6l6 6-6 6",
  menu: "M3 6h18M3 12h18M3 18h18",
  logout: "M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9",
  stop: "M5 5h14v14H5z",
};

export function Icon({ name, size = 18 }: { name: string; size?: number }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={PATHS[name] ?? ""} />
    </svg>
  );
}

// ---------- routing: the part of the address after "#" ----------

const unsaved = new Set<symbol>();
export function confirmNavigation() { return unsaved.size === 0 || window.confirm("Discard unsaved changes?"); }
export function useUnsavedChanges(dirty: boolean) {
  const token = useRef(Symbol());
  useEffect(() => {
    if (!dirty) return;
    const id = token.current;
    unsaved.add(id);
    const leave = (e: BeforeUnloadEvent) => { e.preventDefault(); e.returnValue = ""; };
    window.addEventListener("beforeunload", leave);
    return () => { unsaved.delete(id); window.removeEventListener("beforeunload", leave); };
  }, [dirty]);
  return () => unsaved.delete(token.current);
}

export function useRoute(): [string[], (path: string) => void] {
  const read = () => window.location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const [parts, setParts] = useState<string[]>(read);
  useEffect(() => {
    let accepted = window.location.hash;
    const onChange = () => {
      if (!confirmNavigation()) { window.history.replaceState(null, "", accepted || "#/overview"); return; }
      accepted = window.location.hash;
      setParts(read());
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  const go = useCallback((path: string) => { window.location.hash = "#/" + path.replace(/^\/+/, ""); }, []);
  return [parts, go];
}

// ---------- toasts ----------

type ToastOptions = { action?: { label: string; onClick: () => void }; seconds?: number };
type Toast = { id: number; ok: boolean; text: string; action?: ToastOptions["action"] };
const ToastContext = createContext<(ok: boolean, text: string, options?: ToastOptions) => void>(() => {});
export const useToast = () => useContext(ToastContext);

export function ToastHost({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const next = useRef(1);
  const push = useCallback((ok: boolean, text: string, options?: ToastOptions) => {
    const id = next.current++;
    setToasts(t => [...t.slice(-3), { id, ok, text, action: options?.action }]);
    // Failures stay until dismissed; confirmations clear themselves.
    if (ok) setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), (options?.seconds ?? 4) * 1000);
  }, []);
  return (
    <ToastContext.Provider value={push}>
      {children}
      <div className="toasts" aria-live="polite">
        {toasts.map(t => (
          <div key={t.id} className={"toast " + (t.ok ? "ok" : "bad")} role="status">
            <span>{t.text}</span>
            {t.action && <button className="btn secondary small" onClick={() => { t.action!.onClick(); setToasts(x => x.filter(y => y.id !== t.id)); }}>{t.action.label}</button>}
            <button className="btn ghost small" aria-label="Dismiss" onClick={() => setToasts(x => x.filter(y => y.id !== t.id))}>×</button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

/** A small turning ring for a button or a line that is waiting on the broker. */
export function Spinner({ label }: { label?: string }) {
  return <span className="spinner" role="progressbar" aria-label={label ?? "Working"} />;
}

/**
 * Runs one request, reports the outcome as a toast, and exposes "busy" for disabling buttons. "busy" stays on until the follow-up
 * (usually a reload) has finished too, and "running" names what is in progress so a button can say "Saving…".
 */
export function useAction() {
  const toast = useToast();
  const [running, setRunning] = useState<string | null>(null);
  const run = useCallback(async <T,>(what: string, action: () => Promise<ApiResult<T>>, after?: (data: T) => void | Promise<void>, announceSuccess = true) => {
    setRunning(what);
    try {
      const r = await action();
      if (r.ok) { if (announceSuccess) toast(true, what + ": done."); await after?.(r.data); }
      else toast(false, `${what}: ${describe(r)}`);
      return r;
    } finally { setRunning(null); }
  }, [toast]);
  return { run, busy: running !== null, running };
}

/** Loads one API path into state. "enabled" lets a page skip the request until it makes sense. */
export function useLoad<T>(path: string, pick: (data: any) => T, initial: T, enabled = true) {
  const [data, setData] = useState<T>(initial);
  const [error, setError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const reload = useCallback(async () => {
    if (!enabled) return;
    const r = await get(path);
    if (r.ok) { setData(pick(r.data)); setError(null); } else setError(r.error.message);
    setLoaded(true);
  }, [path, enabled]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { void reload(); }, [reload]);
  return { data, error, loaded, reload };
}

// ---------- layout ----------

export function PageHeader(props: { title: string; lead?: ReactNode; actions?: ReactNode; back?: { label: string; onClick: () => void } }) {
  return (
    <div className="page-header">
      <div>
        {props.back && <button className="crumb" onClick={props.back.onClick}>← {props.back.label}</button>}
        <h1>{props.title}</h1>
        {props.lead && <p className="lead">{props.lead}</p>}
      </div>
      {props.actions && <div className="actions">{props.actions}</div>}
    </div>
  );
}

export function Card(props: { title?: ReactNode; actions?: ReactNode; children: ReactNode; tone?: "danger" | "warn"; className?: string }) {
  return (
    <section className={["card", props.tone, props.className].filter(Boolean).join(" ")}>
      {(props.title || props.actions) && <header className="card-head"><h2>{props.title}</h2>{props.actions && <div className="actions">{props.actions}</div>}</header>}
      {props.children}
    </section>
  );
}

export type Tone = "ok" | "warn" | "bad" | "muted" | "info";
export function Badge({ tone = "muted", children }: { tone?: Tone; children: ReactNode }) {
  return <span className={"badge " + tone}><span className="dot" />{children}</span>;
}

export function Callout({ tone = "info", title, children }: { tone?: "info" | "warn" | "danger"; title?: string; children: ReactNode }) {
  return <div className={"callout " + tone} role={tone === "danger" ? "alert" : "note"}>{title && <strong>{title}</strong>}<div>{children}</div></div>;
}

export function Empty({ icon = "box", title, children }: { icon?: string; title: string; children?: ReactNode }) {
  return <div className="empty"><Icon name={icon} size={30} /><h3>{title}</h3>{children && <div>{children}</div>}</div>;
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: readonly T[]; value: T; onChange: (t: T) => void | boolean }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  return <div className="tabs" role="tablist">{tabs.map((t, i) => <button key={t} ref={el => { refs.current[i] = el; }} role="tab" tabIndex={t === value ? 0 : -1} aria-selected={t === value} className={t === value ? "tab active" : "tab"} onClick={() => onChange(t)} onKeyDown={e => {
    let next = i;
    if (e.key === "ArrowRight") next = (i + 1) % tabs.length;
    else if (e.key === "ArrowLeft") next = (i + tabs.length - 1) % tabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = tabs.length - 1;
    else return;
    e.preventDefault(); if (onChange(tabs[next]) !== false) refs.current[next]?.focus();
  }}>{t}</button>)}</div>;
}

export function Stepper({ steps, current }: { steps: string[]; current: number }) {
  return (
    <ol className="stepper">
      {steps.map((s, i) => (
        <li key={s} className={i < current ? "done" : i === current ? "current" : ""} aria-current={i === current ? "step" : undefined}>
          <span className="num">{i < current ? <Icon name="check" size={14} /> : i + 1}</span>{s}
        </li>
      ))}
    </ol>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: string; tone?: Tone }) {
  return <div className={"stat " + (tone ?? "")}><span className="stat-label">{label}</span><span className="stat-value">{value}</span>{hint && <span className="stat-hint">{hint}</span>}</div>;
}

// ---------- forms ----------

export function Field(props: { label: string; children: ReactNode; hint?: ReactNode; error?: string | null }) {
  const help = useId();
  const children = Children.map(props.children, child => isValidElement(child) && typeof child.type === "string" && ["input", "select", "textarea"].includes(child.type)
    ? cloneElement(child as ReactElement<any>, { "aria-describedby": props.error || props.hint ? help : undefined, "aria-invalid": props.error ? true : undefined }) : child);
  return <label className={"field" + (props.error ? " invalid" : "")}><span>{props.label}</span>{children}{props.error ? <small id={help} className="error">{props.error}</small> : props.hint && <small id={help}>{props.hint}</small>}</label>;
}

export function Check(props: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode; disabled?: boolean }) {
  return <label className="check"><input type="checkbox" checked={props.checked} disabled={props.disabled} onChange={e => props.onChange(e.target.checked)} /> <span>{props.children}</span></label>;
}

export function PasswordInput(props: { label: string; value: string; onChange: (v: string) => void; fresh?: boolean; hint?: string }) {
  return (
    <Field label={props.label} hint={props.hint}>
      <input type="password" aria-label={props.label} autoComplete={props.fresh ? "new-password" : "current-password"} value={props.value} onChange={e => props.onChange(e.target.value)} />
    </Field>
  );
}

/** A value to copy, with a button. Used for commands and for a token that is shown once. */
export function Copyable({ value, label }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* clipboard unavailable: the text is selectable */ }
  }
  return (
    <div className="copyable">
      <code aria-label={label}>{value}</code>
      <button className="btn secondary small" onClick={copy}><Icon name="copy" size={14} /> {copied ? "Copied" : "Copy"}</button>
    </div>
  );
}

/** Several lines of text to copy (a config file or a few commands). Shown as plain text, never interpreted. */
export function Snippet({ title, where, text, language }: { title: string; where?: string; text: string; language?: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try { await navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* clipboard unavailable: the text is selectable */ }
  }
  return (
    <figure className="snippet">
      <figcaption>
        <span><strong>{title}</strong>{where && <span className="muted small"> · {where}</span>}</span>
        <button className="btn secondary small" onClick={copy}><Icon name="copy" size={14} /> {copied ? "Copied" : "Copy"}</button>
      </figcaption>
      <pre aria-label={title} data-language={language}><code>{text}</code></pre>
    </figure>
  );
}

/** Contain keyboard focus and restore the trigger on close. */
export function useModalFocus(onClose: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  const trigger = useRef(document.activeElement as HTMLElement | null);
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    const previous = trigger.current;
    const root = ref.current;
    if (!root) return;
    const targets = () => Array.from(root.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href], [tabindex="0"]')).filter(el => !el.closest('[hidden]'));
    (targets()[0] ?? root).focus();
    const key = (event: KeyboardEvent) => {
      if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); close.current(); }
      if (event.key !== "Tab") return;
      const items = targets();
      const first = items[0] ?? root, last = items.at(-1) ?? root;
      if (!items.length || (event.shiftKey && (document.activeElement === first || document.activeElement === root))) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && (document.activeElement === last || document.activeElement === root)) { event.preventDefault(); first.focus(); }
    };
    root.addEventListener("keydown", key);
    return () => { root.removeEventListener("keydown", key); if (previous?.isConnected) previous.focus(); };
  }, []);
  return ref;
}

/** A modal that asks before something that cannot be undone. With "match", the name must be typed to enable the button. */
export function Confirm(props: { title: string; children: ReactNode; confirmLabel: string; match?: string; danger?: boolean; busy?: boolean; onConfirm: () => void; onCancel: () => void }) {
  const [typed, setTyped] = useState("");
  const ready = !props.match || typed === props.match;
  const dialogRef = useModalFocus(props.onCancel);
  return (
    <div className="overlay" onMouseDown={e => { if (e.target === e.currentTarget) props.onCancel(); }}>
      <div ref={dialogRef} tabIndex={-1} className="dialog" role="dialog" aria-modal="true" aria-label={props.title}>
        <h2>{props.title}</h2>
        <div className="dialog-body">{props.children}</div>
        {props.match && <Field label={`Type ${props.match} to confirm`}><input aria-label="Confirmation" value={typed} onChange={e => setTyped(e.target.value)} autoFocus /></Field>}
        <div className="dialog-actions">
          <button className="btn secondary" onClick={props.onCancel}>Cancel</button>
          <button className={"btn " + (props.danger ? "danger" : "primary")} disabled={!ready || props.busy} onClick={props.onConfirm}>{props.confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}

export function Dialog(props: { title: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
  const dialogRef = useModalFocus(props.onClose);
  return (
    <div className="overlay" onMouseDown={e => { if (e.target === e.currentTarget) props.onClose(); }}>
      <div ref={dialogRef} tabIndex={-1} className={"dialog" + (props.wide ? " wide" : "")} role="dialog" aria-modal="true" aria-label={props.title}>
        <h2>{props.title}</h2>
        {props.children}
      </div>
    </div>
  );
}

// ---------- access controls (ADR 043) ----------

export type TriMode = "off" | "allow" | "review";
const TRI_LABELS: Record<TriMode, string> = { off: "Off", allow: "Allow", review: "Review" };
const TRI_ORDER: TriMode[] = ["off", "allow", "review"];

/**
 * Off, Allow or Review for one kind of action. It is a radio group: one stop for the keyboard, arrows move and choose.
 * "caution" draws Allow in a warning colour, for actions that change or remove things.
 */
export function TriState(props: { label: string; value: TriMode; onChange: (v: TriMode) => void; disabled?: boolean; caution?: boolean; labelledBy?: string }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const move = (from: number, step: number) => {
    const to = (from + step + TRI_ORDER.length) % TRI_ORDER.length;
    props.onChange(TRI_ORDER[to]);
    refs.current[to]?.focus();
  };
  return (
    <div className={"tri" + (props.disabled ? " disabled" : "") + (props.caution ? " caution" : "")} role="radiogroup" aria-label={props.label} aria-labelledby={props.labelledBy} aria-disabled={props.disabled || undefined}>
      {TRI_ORDER.map((m, i) => (
        <button key={m} type="button" role="radio" aria-checked={props.value === m} disabled={props.disabled} tabIndex={props.value === m ? 0 : -1}
          ref={el => { refs.current[i] = el; }} className={"tri-" + m + (props.value === m ? " on" : "")}
          onClick={() => props.onChange(m)}
          onKeyDown={e => {
            if (e.key === "ArrowRight" || e.key === "ArrowDown") { e.preventDefault(); move(i, 1); }
            else if (e.key === "ArrowLeft" || e.key === "ArrowUp") { e.preventDefault(); move(i, -1); }
          }}>
          {TRI_LABELS[m]}
        </button>
      ))}
    </div>
  );
}

/** A list of short values that can be added to and removed from, each checked as it is typed. */
export function ListEditor(props: { label: string; values: string[]; onChange: (v: string[]) => void; check?: (v: string) => string | null; placeholder?: string; addLabel?: string; max?: number; disabled?: boolean; mono?: boolean }) {
  const { values, onChange } = props;
  return (
    <div className="list-editor" role="group" aria-label={props.label}>
      {values.map((v, i) => {
        const problem = props.check?.(v) ?? null;
        return (
          <div key={i} className={"list-row" + (problem ? " invalid" : "")}>
            <input aria-label={`${props.label} ${i + 1}`} aria-invalid={!!problem} className={props.mono ? "mono" : undefined} value={v} disabled={props.disabled} placeholder={props.placeholder} spellCheck={false}
              onChange={e => onChange(values.map((x, j) => (j === i ? e.target.value : x)))} />
            <button type="button" className="btn ghost small" disabled={props.disabled} aria-label={`Remove ${props.label} ${i + 1}`} onClick={() => onChange(values.filter((_, j) => j !== i))}><Icon name="trash" size={14} /></button>
            {problem && <small className="error">{problem}</small>}
          </div>
        );
      })}
      <div><button type="button" className="btn secondary small" disabled={props.disabled || (props.max !== undefined && values.length >= props.max)} onClick={() => onChange([...values, ""])}><Icon name="plus" size={14} /> {props.addLabel ?? "Add"}</button></div>
    </div>
  );
}

/**
 * Whether a section is open, for sections that fold. The first value is decided once, when the section appears (a section with something
 * switched on starts open, one with nothing starts closed); after that only the person decides, so editing a row to Off never closes it.
 */
export function useSectionOpen(initial: boolean): { open: boolean; toggle: () => void; bodyId: string } {
  const [open, setOpen] = useState(initial);
  const bodyId = useId();
  return { open, toggle: () => setOpen(o => !o), bodyId };
}

/** Text that can be folded away: for long instructions, lists of protected paths and advanced settings. A native details element, so it works without scripts. */
export function Disclosure(props: { summary: ReactNode; children: ReactNode; open?: boolean; className?: string }) {
  return <details className={"disclosure" + (props.className ? " " + props.className : "")} open={props.open}><summary>{props.summary}</summary><div className="disclosure-body">{props.children}</div></details>;
}
