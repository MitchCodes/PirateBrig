// Renders a form described in forms.ts: the fields of a connection type, its secret, and a preview of what will be sent.
import { useMemo } from "react";
import { configFromValues, secretFromValues, type FieldDef, type FormSpec, type Values } from "../forms";
import { Callout, Check, Field } from "../ui";

export type FormState = { values: Values; extra: Record<string, unknown>; secrets: Record<string, string> };

function FieldInput({ f, value, onChange }: { f: FieldDef; value: Values[string]; onChange: (v: Values[string]) => void }) {
  switch (f.kind) {
    case "text":
      return <Field label={f.label} hint={f.hint}><input aria-label={f.label} value={String(value ?? "")} placeholder={f.placeholder} onChange={e => onChange(e.target.value)} /></Field>;
    case "number":
      return <Field label={f.label} hint={f.hint}><input aria-label={f.label} inputMode="numeric" value={String(value ?? "")} placeholder={f.placeholder} onChange={e => onChange(e.target.value)} /></Field>;
    case "select":
      return <Field label={f.label} hint={f.hint}><select aria-label={f.label} value={String(value ?? f.default)} onChange={e => onChange(e.target.value)}>{f.options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></Field>;
    case "check":
      return <div className="field-check"><Check checked={!!value} onChange={onChange}>{f.label}</Check>{f.hint && <small className="muted">{f.hint}</small>}</div>;
    case "lines":
    case "records":
      return <Field label={f.label} hint={f.hint}><textarea aria-label={f.label} className="rules" rows={4} spellCheck={false} value={String(value ?? "")} placeholder={f.placeholder ?? "one per line"} onChange={e => onChange(e.target.value)} /></Field>;
    case "perms": {
      const chosen = Array.isArray(value) ? value : [];
      return (
        <fieldset className="perms">
          <legend>{f.label}</legend>
          {f.hint && <small className="muted">{f.hint}</small>}
          {f.options.map(([v, l]) => <Check key={v} checked={chosen.includes(v)} onChange={on => onChange(on ? [...chosen, v] : chosen.filter(x => x !== v))}>{l}</Check>)}
        </fieldset>
      );
    }
  }
}

export function SpecFields({ spec, state, set, editing }: { spec: FormSpec; state: FormState; set: (s: FormState) => void; editing: boolean }) {
  const preview = useMemo(() => JSON.stringify(configFromValues(spec, state.values, state.extra), null, 2), [spec, state.values, state.extra]);
  const secret = spec.secret;
  const secretGiven = secretFromValues(spec, state.secrets) !== undefined;
  const setSecret = (key: string, v: string) => set({ ...state, secrets: { ...state.secrets, [key]: v } });
  const keepNote = editing ? "Leave empty to keep the stored one. " : "";
  return (
    <>
      {spec.intro && <p>{spec.intro}</p>}
      <div className="grid">
        {spec.fields.filter(f => f.kind !== "lines" && f.kind !== "records" && f.kind !== "perms" && f.kind !== "check").map(f => (
          <FieldInput key={f.key} f={f} value={state.values[f.key]} onChange={v => set({ ...state, values: { ...state.values, [f.key]: v } })} />
        ))}
      </div>
      {spec.fields.filter(f => f.kind === "check" || f.kind === "perms").map(f => (
        <FieldInput key={f.key} f={f} value={state.values[f.key]} onChange={v => set({ ...state, values: { ...state.values, [f.key]: v } })} />
      ))}
      <div className="grid">
        {spec.fields.filter(f => f.kind === "lines" || f.kind === "records").map(f => (
          <FieldInput key={f.key} f={f} value={state.values[f.key]} onChange={v => set({ ...state, values: { ...state.values, [f.key]: v } })} />
        ))}
      </div>
      {spec.fields.some(f => f.kind === "check" && f.warn && state.values[f.key]) && <Callout tone="warn">One of the boxes you ticked widens what agents can do. Check each one is what you mean.</Callout>}

      {secret?.kind === "token" && (
        <Field label={secret.label} hint={keepNote + secret.hint}>
          <textarea aria-label={secret.label} className="secret" autoComplete="off" spellCheck={false} rows={2} value={state.secrets.secret ?? ""} onChange={e => setSecret("secret", e.target.value)} />
        </Field>
      )}
      {secret?.kind === "json" && (
        <>
          <p className="muted small">{keepNote}{secret.hint}</p>
          <div className="grid">
            {secret.fields.map(f => (
              <Field key={f.key} label={f.label} hint={f.hint}>
                {f.multiline
                  ? <textarea aria-label={f.label} className="secret" autoComplete="off" spellCheck={false} rows={4} value={state.secrets[f.key] ?? ""} onChange={e => setSecret(f.key, e.target.value)} />
                  : <input aria-label={f.label} type="password" autoComplete="off" value={state.secrets[f.key] ?? ""} onChange={e => setSecret(f.key, e.target.value)} />}
              </Field>
            ))}
          </div>
        </>
      )}
      {editing && secret && !secretGiven && <p className="muted small">The stored secret stays as it is.</p>}
      {spec.notes?.map(n => <p key={n} className="muted small">{n}</p>)}
      <details className="advanced">
        <summary>The configuration this sends</summary>
        <pre aria-label="Configuration preview">{preview}</pre>
        <p className="muted small">The broker checks it and reports any problem field by field. The secret is never part of it.</p>
      </details>
    </>
  );
}
