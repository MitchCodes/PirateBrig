import { type GatewayTest, LOGIN_SHELL_WORDS } from "./api";
import { Callout, Icon } from "./ui";

/** Report only evidence supplied by the broker; missing fields are not failures. */
export function TestResults({ result, ssh = false }: { result: GatewayTest; ssh?: boolean }) {
  const rows: [string, boolean | null, string][] = [];
  const add = (name: string, value: unknown, ok: boolean, detail?: string) => rows.push([name, value == null || ["not_checked", "not_run", "skipped"].includes(String(value)) ? null : ok, value == null ? "Not reported by this test" : detail ?? String(value)]);
  if (ssh) {
    add("Host key", result.hostKey, result.hostKey === "verified");
    add("Authentication", result.authenticated, result.authenticated === true, result.authenticated ? "Authenticated" : "Authentication failed");
    if (result.helperReviewed !== undefined) add("Helper", result.helperReviewed, result.helperReviewed === "matches");
    else {
      add("Login shell", result.shell, result.shell !== "unknown", result.shell ? LOGIN_SHELL_WORDS[result.shell] : undefined);
      add("Quoting", result.quoting, result.quoting === "exact");
      add("Command frame", result.framing, result.framing === "ok");
    }
    add("Typed actions", result.typedOperations, result.typedOperations === "ready");
    if (result.shellTools) add("Programs", result.shellTools, !result.shellTools.missing.length, result.shellTools.missing.length ? "Missing: " + result.shellTools.missing.join(", ") : "Required programs found");
  }
  return <>
    <Callout tone={result.ok ? "info" : "danger"} title={result.ok ? "Connection test passed" : "Connection test failed"}>{result.reason ?? result.detail ?? (result.ok ? "The broker completed this test." : "The broker did not provide a reason.")}</Callout>
    {rows.length > 0 && <ul className="checklist">{rows.map(([name, ok, detail]) => <li key={name} className={ok === null ? "" : ok ? "done" : "failed"}><Icon name={ok === null ? "clock" : ok ? "check" : "alert"} size={16} /><strong>{name}</strong><span>{detail}</span></li>)}</ul>}
    {!result.ok && <p className="muted small">Keep the connection off. Check the reported failure, update its settings or follow Host setup, then test again. Unreported checks do not establish that the host is ready.</p>}
  </>;
}
