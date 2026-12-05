// The typed settings of an SSH connection (ADR 043 to 047): what the broker may look at and change on a Linux host, a class at a time.
// This file holds the form state, its conversion to and from the connection's configuration, and the checks that decide which
// choices are offered. The broker checks everything again and is the one that counts; nothing here is a security boundary.

export type Mode = "off" | "allow" | "review";
export const MODES: readonly Mode[] = ["off", "allow", "review"];

export type Four = { read: Mode; update: Mode; write: Mode; delete: Mode };
export type ScopedFour = Four & { only: boolean; names: string[] };
export type Verbs = { read: Mode; create: Mode; write: Mode; modify: Mode; delete: Mode };
export const VERB_NAMES = ["read", "create", "write", "modify", "delete"] as const;
export type Verb = (typeof VERB_NAMES)[number];
export type FileEntry = { path: string } & Verbs;
export type Programs = { systemctl: string; journalctl: string; docker: string; kubectl: string; sudo: string };

export type SshAccess = {
  allowEverything: boolean;
  resources: Mode;
  systemd: { read: Mode; update: Mode; write: Mode };
  docker: ScopedFour;
  kubernetes: ScopedFour;
  files: { general: Verbs; entries: FileEntry[]; deny: string[] };
  programs: Programs;
};

export const OFF_FOUR: Four = { read: "off", update: "off", write: "off", delete: "off" };
export const OFF_VERBS: Verbs = { read: "off", create: "off", write: "off", modify: "off", delete: "off" };
export const EMPTY_ACCESS: SshAccess = {
  allowEverything: false, resources: "off",
  systemd: { read: "off", update: "off", write: "off" },
  docker: { ...OFF_FOUR, only: false, names: [] },
  kubernetes: { ...OFF_FOUR, only: false, names: [] },
  files: { general: { ...OFF_VERBS }, entries: [], deny: [] },
  programs: { systemctl: "", journalctl: "", docker: "", kubectl: "", sudo: "" },
};

export const LIMITS = { containers: 100, namespaces: 50, entries: 50, deny: 50, denyCharacters: 8192 } as const;

// ---------- the same spellings the broker accepts ----------

const CONTAINER = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const HEX_ONLY = /^[0-9a-f]{1,64}$/;
const NAMESPACE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const PROGRAM = /^\/[A-Za-z0-9_./-]{1,200}$/;
// Characters a path may not hold: control characters, and anything a shell or a glob would read.
// eslint-disable-next-line no-control-regex
const BAD_PATH_CHARACTER = /[\u0000-\u001f\u007f\\$%*?[\]{}`"'<>|;&!#]/;

export const containerProblem = (name: string): string | null =>
  !name.trim() ? null : !CONTAINER.test(name) || HEX_ONLY.test(name)
    ? "Letters, digits, _ . and -, up to 128 characters, starting with a letter or digit, and not only hex digits (Docker would read that as an id)."
    : null;

export const namespaceProblem = (name: string): string | null =>
  !name.trim() ? null : NAMESPACE.test(name) ? null : "Lower-case letters, digits and -, up to 63 characters, starting and ending with a letter or digit.";

/** Why a path cannot be used, or null. "~" and "~/x" are the SSH account's home. The host works out what they are; this only checks the spelling. */
export function pathProblem(path: string): string | null {
  if (!path) return null;
  if (path.length > 1024) return "At most 1024 characters.";
  if (path === "/") return "The whole file system cannot be named here; use the general settings.";
  if (path === "~") return null;
  let rest: string;
  if (path.startsWith("~/")) rest = path.slice(2);
  else if (path.startsWith("/")) rest = path.slice(1);
  else return path.startsWith("~") ? "Only ~ or ~/ for the home folder; another account's home is not available." : "Start with / or ~/ .";
  if (rest.endsWith("/")) return "Do not end with /.";
  const parts = rest.split("/");
  if (parts.length > 40) return "At most 40 parts.";
  for (const part of parts) {
    if (part.length === 0) return "No empty parts (//).";
    if (part === "." || part === "..") return "No . or .. parts: a path cannot climb out of where it starts.";
    if (part.length > 255) return "A part is at most 255 characters.";
    if (BAD_PATH_CHARACTER.test(part)) return "Contains a character that is not allowed in a path here (no spaces-as-quotes, globs, $ or similar).";
  }
  return null;
}

export const programProblem = (path: string): string | null =>
  !path.trim() ? null : PROGRAM.test(path) && !path.includes("//") && !path.includes("/../") && !path.endsWith("/..") ? null : "An absolute path of letters, digits and _ . / - only.";

// ---------- what is switched on ----------

const anyOn = (m: Record<string, unknown>, keys: readonly string[]) => keys.some(k => m[k] !== "off");
export const verbsOn = (v: Verbs) => anyOn(v, VERB_NAMES);

/** True when any typed setting is on, which needs Strict mode and a key. */
export function typedOn(a: SshAccess): boolean {
  return a.resources !== "off" || anyOn(a.systemd, ["read", "update", "write"]) || anyOn(a.docker, ["read", "update", "write", "delete"]) || anyOn(a.kubernetes, ["read", "update", "write", "delete"])
    || verbsOn(a.files.general) || a.files.entries.some(e => verbsOn(e) || e.path.trim() !== "");
}

/** Everything that is switched on, in words, for the summary under the card titles. */
export function summaryOf(m: Record<string, unknown>, keys: readonly string[]): string {
  const on = keys.filter(k => m[k] !== "off").map(k => `${k}: ${m[k] === "review" ? "review" : "allow"}`);
  return on.length ? on.join(" · ") : "all off";
}

// ---------- to and from the connection's configuration ----------

const modeOf = (v: unknown): Mode => (v === "allow" || v === "review" ? v : "off");
const text = (v: unknown) => (typeof v === "string" ? v : "");
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" ? (v as Record<string, unknown>) : {});

export function accessFrom(c: any): SshAccess {
  const s = obj(c?.systemd), d = obj(c?.docker), k = obj(c?.kubernetes), f = obj(c?.files), g = obj(f.general), p = obj(c?.programs);
  const verbs = (o: Record<string, unknown>): Verbs => ({ read: modeOf(o.read), create: modeOf(o.create), write: modeOf(o.write), modify: modeOf(o.modify), delete: modeOf(o.delete) });
  return {
    allowEverything: c?.allowEverything === true,
    resources: modeOf(c?.resources),
    systemd: { read: modeOf(s.read), update: modeOf(s.update), write: modeOf(s.write) },
    docker: { read: modeOf(d.read), update: modeOf(d.update), write: modeOf(d.write), delete: modeOf(d.delete), only: d.onlyContainers === true, names: strings(d.containers) },
    kubernetes: { read: modeOf(k.read), update: modeOf(k.update), write: modeOf(k.write), delete: modeOf(k.delete), only: k.onlyNamespaces === true, names: strings(k.namespaces) },
    files: {
      general: verbs(g),
      entries: (Array.isArray(f.entries) ? f.entries : []).map((e: unknown) => ({ path: text(obj(e).path), ...verbs(obj(e)) })),
      deny: strings(f.deny),
    },
    programs: { systemctl: text(p.systemctl), journalctl: text(p.journalctl), docker: text(p.docker), kubectl: text(p.kubectl), sudo: text(p.sudo) },
  };
}

const onlyOn = (m: Record<string, Mode>): Record<string, unknown> => Object.fromEntries(Object.entries(m).filter(([, v]) => v !== "off"));
const nonEmpty = <T extends object>(o: T): T | undefined => (Object.keys(o).length ? o : undefined);
const clean = (names: string[]) => names.map(n => n.trim()).filter(Boolean);

/**
 * The keys to add to the connection's configuration. A setting that is off is left out, so a connection that uses none of this
 * has exactly the document it had before these settings existed.
 */
export function accessConfig(a: SshAccess): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (a.allowEverything) out.allowEverything = true;
  if (a.resources !== "off") out.resources = a.resources;
  const systemd = nonEmpty(onlyOn(a.systemd));
  if (systemd) out.systemd = systemd;

  const scoped = (x: ScopedFour, onlyKey: string, listKey: string) => {
    const modes = onlyOn({ read: x.read, update: x.update, write: x.write, delete: x.delete });
    if (x.only) { modes[onlyKey] = true; modes[listKey] = clean(x.names); }
    return nonEmpty(modes);
  };
  const docker = scoped(a.docker, "onlyContainers", "containers");
  if (docker) out.docker = docker;
  const kubernetes = scoped(a.kubernetes, "onlyNamespaces", "namespaces");
  if (kubernetes) out.kubernetes = kubernetes;

  const general = nonEmpty(onlyOn(a.files.general));
  const entries = a.files.entries.filter(e => e.path.trim() !== "").map(({ path, ...v }) => ({ path: path.trim(), ...onlyOn(v) }));
  const deny = clean(a.files.deny);
  const files: Record<string, unknown> = {};
  if (general) files.general = general;
  if (entries.length) files.entries = entries;
  if (deny.length) files.deny = deny;
  if (nonEmpty(files)) out.files = files;

  const programs = nonEmpty(Object.fromEntries(Object.entries(a.programs).filter(([, v]) => v.trim() !== "").map(([k, v]) => [k, v.trim()])));
  if (programs) out.programs = programs;
  return out;
}

// ---------- checks ----------

/** Everything that stops a save, in words. The fields show their own messages; this is the list behind the button. */
export function accessProblems(a: SshAccess, ctx: { mode: string; authentication: string }): string[] {
  const out: string[] = [];
  if (typedOn(a) && ctx.mode !== "strict") out.push("The settings under \"What the broker may look at and change\" need Strict mode.");
  if (typedOn(a) && ctx.authentication !== "key") out.push("The settings under \"What the broker may look at and change\" need key sign-in, not a password.");
  const names = (list: string[], bad: (s: string) => string | null, what: string, max: number) => {
    const set = clean(list);
    if (set.some(n => bad(n))) out.push(`${what}: one of the names is not valid.`);
    if (set.length > max) out.push(`${what}: at most ${max}.`);
  };
  if (a.docker.only) { names(a.docker.names, containerProblem, "Docker containers", LIMITS.containers); if (!clean(a.docker.names).length) out.push("Docker: name at least one container, or switch off \"only certain containers\"."); }
  if (a.kubernetes.only) { names(a.kubernetes.names, namespaceProblem, "Kubernetes namespaces", LIMITS.namespaces); if (!clean(a.kubernetes.names).length) out.push("Kubernetes: name at least one namespace, or switch off \"only certain namespaces\"."); }
  const paths = a.files.entries.map(e => e.path.trim()).filter(Boolean);
  if (paths.some(p => pathProblem(p))) out.push("Files: one of the paths is not valid.");
  if (new Set(paths).size !== paths.length) out.push("Files: a path is listed twice.");
  if (paths.length > LIMITS.entries) out.push(`Files: at most ${LIMITS.entries} paths.`);
  const deny = clean(a.files.deny);
  if (deny.some(p => pathProblem(p))) out.push("Files: one of the never-touch paths is not valid.");
  if (deny.length > LIMITS.deny) out.push(`Files: at most ${LIMITS.deny} never-touch paths.`);
  if (deny.reduce((n, p) => n + p.length, 0) > LIMITS.denyCharacters) out.push(`Files: the never-touch paths are at most ${LIMITS.denyCharacters} characters in all.`);
  if (Object.values(a.programs).some(p => programProblem(p))) out.push("Program locations: an absolute path of letters, digits and _ . / - only.");
  return out;
}
