import { describe, expect, it } from "vitest";
import { EMPTY_SSH, sshConfig, sshFormFrom } from "./api";
import {
  EMPTY_ACCESS, accessConfig, accessFrom, accessProblems, allowViaShell, classTouched, containerProblem, namespaceProblem, pathProblem, programProblem, typedOn, withoutClass, type SshAccess,
} from "./sshAccess";

// The broker's source text, so the form can only name settings the broker reads, and the file paths it accepts are the ones the broker accepts.
const sources = import.meta.glob("../../../PirateBrig.Broker/Connections/*.cs", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
const fixtures = import.meta.glob("../../../../tests/fixtures/fs_paths.json", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
const source = (file: string) => Object.entries(sources).find(([p]) => p.endsWith("/" + file))![1];

const keysOf = (text: string, record: string) => {
  const m = text.match(new RegExp(`record ${record}\\(([\\s\\S]*?)\\);`));
  expect(m, record).toBeTruthy();
  return new Set([...m![1].matchAll(/(?:^|,)\s*(?:[\w<>?,.]+\s+)(\w+)\s*(?:=|(?=,)|$)/g)].map(x => x[1][0].toLowerCase() + x[1].slice(1)));
};

const full: SshAccess = {
  allowEverything: false, viaShell: [], resources: "allow",
  systemd: { read: "allow", update: "review", write: "off" },
  docker: { read: "allow", update: "allow", write: "off", delete: "review", only: true, names: ["web", " cache ", ""] },
  kubernetes: { read: "allow", update: "off", write: "off", delete: "off", only: true, names: ["apps"] },
  files: {
    general: { read: "allow", create: "off", write: "off", modify: "off", delete: "off" },
    entries: [{ path: "~/notes", read: "allow", create: "allow", write: "review", modify: "off", delete: "off" }, { path: "", read: "allow", create: "off", write: "off", modify: "off", delete: "off" }],
    deny: ["~/private", ""],
  },
  programs: { systemctl: "", journalctl: "", docker: "/opt/bin/docker", kubectl: "", sudo: "" },
};

describe("the typed settings of an SSH connection", () => {
  it("add nothing to a connection that uses none of them, so its document is exactly what it was", () => {
    expect(accessConfig(EMPTY_ACCESS)).toEqual({});
    const f = { ...EMPTY_SSH, address: "192.0.2.1", username: "brig", fingerprint: "SHA256:" + "A".repeat(43) };
    expect(sshConfig(f)).toEqual({ address: "192.0.2.1", port: 22, username: "brig", fingerprint: f.fingerprint, authentication: "key", allow: [], deny: [], acknowledgeRisky: false });
    expect(typedOn(EMPTY_ACCESS)).toBe(false);
  });

  it("leave out whatever is off, drop blank names and paths, and say Allow everything and the risk acknowledgement together", () => {
    const c = accessConfig(full);
    expect(c).toEqual({
      resources: "allow",
      systemd: { read: "allow", update: "review" },
      docker: { read: "allow", update: "allow", delete: "review", onlyContainers: true, containers: ["web", "cache"] },
      kubernetes: { read: "allow", onlyNamespaces: true, namespaces: ["apps"] },
      files: { general: { read: "allow" }, entries: [{ path: "~/notes", read: "allow", create: "allow", write: "review" }], deny: ["~/private"] },
      programs: { docker: "/opt/bin/docker" },
    });
    const all = sshConfig({ ...EMPTY_SSH, mode: "strict", access: { ...EMPTY_ACCESS, allowEverything: true } }) as Record<string, unknown>;
    expect(all.allowEverything).toBe(true);
    expect(all.acknowledgeRisky).toBe(true);
  });

  it("read back to the same form that made them", () => {
    const sent = accessConfig(full);
    const back = accessFrom(sent);
    expect(accessConfig(back)).toEqual(sent);
    expect(back.docker.names).toEqual(["web", "cache"]);
    expect(back.files.entries).toHaveLength(1);
    // An unknown or missing mode is Off, never On.
    expect(accessFrom({ resources: "everything", systemd: { read: 5 } })).toEqual(EMPTY_ACCESS);
    expect(sshFormFrom({ address: "192.0.2.1", mode: "strict", ...sent }).access).toEqual(back);
  });

  it("need a key for the helper, or each section allowed through the login shell, and name at least one container or namespace when they limit to some", () => {
    expect(accessProblems(full, { mode: "strict", authentication: "key" })).toEqual([]);
    expect(accessProblems(full, { mode: "strict", authentication: "password" }).join(" ")).toMatch(/key sign-in/);
    expect(accessProblems(EMPTY_ACCESS, { mode: "standard", authentication: "password" })).toEqual([]);
    // Without the helper a section that is on has to be allowed through the shell, whatever the sign-in is.
    const standard = accessProblems(full, { mode: "standard", authentication: "password" }).join(" ");
    for (const title of ["System resources", "systemd", "Docker", "Kubernetes", "Files"]) expect(standard).toContain(title);
    expect(standard).toMatch(/through the password/);
    expect(accessProblems(full, { mode: "standard", authentication: "key" }).join(" ")).toMatch(/through the login shell/);
    let allowed = full;
    for (const c of ["resources", "systemd", "docker", "kubernetes", "files"] as const) allowed = allowViaShell(allowed, c);
    expect(accessProblems(allowed, { mode: "standard", authentication: "password" })).toEqual([]);
    // The login shell and the helper are never combined.
    expect(accessProblems(allowed, { mode: "strict", authentication: "key" }).join(" ")).toMatch(/not used with the reviewed helper/);
    const none = { ...full, docker: { ...full.docker, names: [""] }, kubernetes: { ...full.kubernetes, names: [] } };
    const text = accessProblems(none, { mode: "strict", authentication: "key" }).join(" ");
    expect(text).toMatch(/Docker: name at least one container/);
    expect(text).toMatch(/Kubernetes: name at least one namespace/);
  });

  it("keep the login-shell choice per section, in the broker's order, and send it only when something is allowed", () => {
    expect(accessConfig(EMPTY_ACCESS)).not.toHaveProperty("viaShell");
    const a = allowViaShell(allowViaShell(EMPTY_ACCESS, "files"), "docker");
    expect(a.viaShell).toEqual(["docker", "files"]);
    expect(accessConfig(a).viaShell).toEqual(["docker", "files"]);
    expect(accessFrom({ viaShell: ["files", "bogus", "resources", 5] }).viaShell).toEqual(["resources", "files"]);
    // The helper is never combined with it: a strict connection sends none.
    expect(sshConfig({ ...EMPTY_SSH, mode: "strict", access: a })).not.toHaveProperty("viaShell");
    expect(sshConfig({ ...EMPTY_SSH, mode: "standard", access: a })).toHaveProperty("viaShell", ["docker", "files"]);
    expect(sshFormFrom({ address: "192.0.2.1", viaShell: ["systemd"] }).access.viaShell).toEqual(["systemd"]);
  });

  it("turn a section off and take it out of the login shell together, and say which sections have something in them", () => {
    const a = allowViaShell({ ...EMPTY_ACCESS, docker: { ...EMPTY_ACCESS.docker, read: "allow", only: true, names: ["web"] } }, "docker");
    expect(classTouched(a, "docker")).toBe(true);
    expect(classTouched(a, "systemd")).toBe(false);
    expect(classTouched(allowViaShell(EMPTY_ACCESS, "resources"), "resources")).toBe(true);
    expect(classTouched({ ...EMPTY_ACCESS, files: { ...EMPTY_ACCESS.files, deny: ["~/x"] } }, "files")).toBe(true);
    const b = withoutClass(a, "docker");
    expect(b.viaShell).toEqual([]);
    expect(b.docker).toEqual(EMPTY_ACCESS.docker);
    expect(typedOn(b)).toBe(false);
    // The shared empty value is never changed by taking a section out.
    expect(EMPTY_ACCESS.docker.names).toEqual([]);
  });

  it("refuse a path listed twice, a bad path, too many, and a never-touch list that is too long", () => {
    const ctx = { mode: "strict", authentication: "key" };
    const entry = (path: string) => ({ path, read: "allow" as const, create: "off" as const, write: "off" as const, modify: "off" as const, delete: "off" as const });
    const withFiles = (entries: ReturnType<typeof entry>[], deny: string[] = []) => ({ ...EMPTY_ACCESS, files: { ...EMPTY_ACCESS.files, entries, deny } });
    expect(accessProblems(withFiles([entry("~/a"), entry("~/a")]), ctx).join(" ")).toMatch(/listed twice/);
    expect(accessProblems(withFiles([entry("../x")]), ctx).join(" ")).toMatch(/not valid/);
    expect(accessProblems(withFiles(Array.from({ length: 51 }, (_, i) => entry("~/p" + i))), ctx).join(" ")).toMatch(/at most 50 paths/);
    const long = Array.from({ length: 16 }, (_, i) => "~/" + String.fromCharCode(97 + i).repeat(255) + "/" + "z".repeat(255));
    expect(accessProblems(withFiles([], long), ctx).join(" ")).toMatch(/8192 characters/);
    expect(accessProblems({ ...EMPTY_ACCESS, programs: { ...EMPTY_ACCESS.programs, sudo: "sudo" } }, ctx).join(" ")).toMatch(/Program locations/);
  });
});

describe("the spellings the form accepts", () => {
  it("are the ones the broker accepts for containers, namespaces and programs", () => {
    for (const ok of ["web", "my_app-1", "a.b", "Z9"]) expect(containerProblem(ok), ok).toBeNull();
    // A name that is only hex digits could be read by Docker as an id, so it is refused.
    for (const bad of ["cafe", "0123", "-x", "a b", "a/b", "a".repeat(129), "é"]) expect(containerProblem(bad), bad).not.toBeNull();
    for (const ok of ["web", "kube-system", "a1"]) expect(namespaceProblem(ok), ok).toBeNull();
    for (const bad of ["Web", "-a", "a-", "a_b", "a".repeat(64), "a.b"]) expect(namespaceProblem(bad), bad).not.toBeNull();
    for (const ok of ["/usr/bin/docker", "/opt/x_y/bin-z.1"]) expect(programProblem(ok), ok).toBeNull();
    for (const bad of ["docker", "/a b", "/a//b", "/a/../b", "/a/..", "/a;id"]) expect(programProblem(bad), bad).not.toBeNull();
  });

  it("judge every shared path example the way the broker and the helper do", () => {
    const raw = Object.values(fixtures)[0];
    expect(raw).toBeTruthy();
    const vectors = JSON.parse(raw).vectors as { path: string; allowRoot: boolean; valid: boolean }[];
    expect(vectors.length).toBeGreaterThan(40);
    // The form never offers "/" alone (the general setting is its own row), which is the allowRoot=false reading of the table.
    for (const v of vectors.filter(x => !x.allowRoot)) {
      // The form treats a blank path as "not yet filled in", which the broker calls invalid.
      if (v.path === "") continue;
      const problem = pathProblem(v.path);
      // JavaScript strings are UTF-16: a lone surrogate cannot be written in the shared file, so no vector here has one.
      expect(problem === null, `${JSON.stringify(v.path)}: ${problem}`).toBe(v.valid);
    }
  });
});

describe("the form and the broker", () => {
  it("name the same settings", () => {
    const connector = source("SshConnector.cs");
    const broker = keysOf(connector, "Config");
    const access = source("SshAccess.cs");

    const everything = accessConfig({ ...full, allowEverything: true, kubernetes: { ...full.kubernetes, delete: "allow" }, programs: { systemctl: "/a", journalctl: "/b", docker: "/c", kubectl: "/d", sudo: "/e" } });
    const sent = sshConfig({ ...EMPTY_SSH, mode: "strict", access: { ...full, allowEverything: true, kubernetes: { ...full.kubernetes, delete: "allow" }, programs: { systemctl: "/a", journalctl: "/b", docker: "/c", kubectl: "/d", sudo: "/e" } } }) as Record<string, any>;
    expect([...Object.keys(sent)].filter(k => !broker.has(k))).toEqual([]);

    const check = (value: Record<string, unknown> | undefined, record: string) => {
      const known = keysOf(access, record);
      expect(known.size, record).toBeGreaterThan(1);
      expect(Object.keys(value ?? {}).filter(k => !known.has(k)), record).toEqual([]);
    };
    check(everything.systemd as Record<string, unknown>, "SystemdAccess");
    check(everything.docker as Record<string, unknown>, "DockerAccess");
    check(everything.kubernetes as Record<string, unknown>, "KubernetesAccess");
    check(everything.files as Record<string, unknown>, "FilesAccess");
    check((everything.files as any).general, "FsVerbs");
    check((everything.files as any).entries[0], "FsEntry");
    check(everything.programs as Record<string, unknown>, "ProgramPaths");
  });

  it("limit lists the way the broker does", () => {
    const access = source("SshAccess.cs");
    for (const [name, value] of [["MaxContainers", 100], ["MaxNamespaces", 50], ["MaxEntries", 50], ["MaxDeny", 50], ["MaxDenyCharacters", 8192]] as const) {
      expect(access, name).toMatch(new RegExp(`${name} = ${value};`));
    }
  });
});
