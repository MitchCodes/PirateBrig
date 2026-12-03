import { describe, expect, it } from "vitest";
import { CLIENTS, DOCKER_ADAPTER_PATH, methodsFor, recipeFor, validAgentName, type ClientId, type MethodId, type SnippetInput } from "./clientSnippets";

const base: SnippetInput = {
  client: "claude-code", method: "local", agent: "claude-code", adapterPath: "C:\\Program Files\\PirateBrig\\mcp\\piratebrig-mcp.exe",
  gatewayUrl: "https://brig.example.test:8443/mcp", sshTarget: "piratebrig-agent@brig.example.test", container: "piratebrig",
};
const text = (i: Partial<SnippetInput>) => recipeFor({ ...base, ...i }).snippets.map(s => s.text).join("\n---\n");
const allClients = CLIENTS.map(c => c.id) as ClientId[];
const allMethods: MethodId[] = ["local", "ssh", "docker", "gateway"];

describe("agent names and inputs", () => {
  it("only lets a name through that the broker would accept, so nothing odd reaches a command line", () => {
    for (const bad of ["", "A", "x", "-a", "a b", "a;b", "a$(x)", "a\"b", "../x", "a".repeat(64)]) expect(validAgentName(bad), bad).toBe(false);
    for (const good of ["ab", "claude-code", "agent-1", "a".repeat(63)]) expect(validAgentName(good), good).toBe(true);
    for (const client of allClients) for (const method of allMethods) {
      const r = recipeFor({ ...base, client, method, agent: "x; rm -rf /" });
      expect(r.problem, client + method).toBeTruthy();
      expect(r.snippets).toEqual([]);
    }
  });

  it("refuses an address or target that could carry extra words", () => {
    expect(recipeFor({ ...base, method: "gateway", gatewayUrl: "http://brig.example.test/mcp" }).problem).toMatch(/https/);
    expect(recipeFor({ ...base, method: "gateway", gatewayUrl: "https://a.test/mcp\" --evil" }).problem).toBeTruthy();
    expect(recipeFor({ ...base, method: "ssh", sshTarget: "a@b -oProxyCommand=x" }).problem).toBeTruthy();
    expect(recipeFor({ ...base, method: "docker", container: "x --privileged" }).problem).toBeTruthy();
    expect(recipeFor({ ...base, method: "local", adapterPath: "  " }).problem).toBeTruthy();
  });
});

describe("no secret in any snippet", () => {
  it("never contains a token-looking value, only a placeholder, an environment variable or a prompt", () => {
    for (const client of allClients) for (const method of allMethods) {
      const t = text({ client, method });
      expect(t, client + method).not.toMatch(/pbt_[A-Za-z0-9_-]{20,}/);
      if (method === "gateway") expect(t, client).toMatch(/PIRATEBRIG_TOKEN|<paste the agent's token>|\$\{input:/);
    }
  });
});

describe("Claude Code", () => {
  it("adds a local program after the -- separator, quoting a path with spaces", () => {
    expect(text({})).toBe('claude mcp add piratebrig -- "C:\\Program Files\\PirateBrig\\mcp\\piratebrig-mcp.exe" --agent claude-code');
  });
  it("adds the gateway with a bearer header and a placeholder token", () => {
    expect(text({ method: "gateway" })).toBe('claude mcp add --transport http piratebrig https://brig.example.test:8443/mcp --header "Authorization: Bearer <paste the agent\'s token>"');
  });
  it("runs the adapter through docker exec -i as the agent account, never with a terminal", () => {
    const t = text({ method: "docker" });
    expect(t).toBe(`claude mcp add piratebrig -- docker exec -i -u 10004 piratebrig ${DOCKER_ADAPTER_PATH} --agent claude-code`);
    expect(t).not.toMatch(/ -t| -it/);
  });
});

describe("Codex CLI", () => {
  it("writes the entry shape that was run against Codex CLI (docs/examples/codex-config.toml): command and args", () => {
    const toml = recipeFor({ ...base, client: "codex", adapterPath: "/opt/piratebrig/mcp/piratebrig-mcp" }).snippets.find(s => s.language === "toml")!.text;
    expect(toml).toBe('[mcp_servers.piratebrig]\ncommand = "/opt/piratebrig/mcp/piratebrig-mcp"\nargs = ["--agent", "claude-code"]');
  });
  it("takes a remote token from an environment variable", () => {
    const r = recipeFor({ ...base, client: "codex", method: "gateway" });
    expect(r.snippets[0].text).toBe("codex mcp add piratebrig --url https://brig.example.test:8443/mcp --bearer-token-env-var PIRATEBRIG_TOKEN");
    expect(r.snippets[1].text).toContain('bearer_token_env_var = "PIRATEBRIG_TOKEN"');
    expect(r.tested).toBe(true);
  });
  it("escapes backslashes in a Windows path so the TOML stays valid", () => {
    const toml = recipeFor({ ...base, client: "codex" }).snippets.find(s => s.language === "toml")!.text;
    expect(toml).toContain('command = "C:\\\\Program Files\\\\PirateBrig\\\\mcp\\\\piratebrig-mcp.exe"');
  });
});

describe("JSON clients", () => {
  it("Claude Desktop uses mcpServers with command and args, and says the file starts local programs only", () => {
    const r = recipeFor({ ...base, client: "claude-desktop" });
    expect(JSON.parse(r.snippets[0].text)).toEqual({ mcpServers: { piratebrig: { command: base.adapterPath, args: ["--agent", "claude-code"] } } });
    const remote = recipeFor({ ...base, client: "claude-desktop", method: "gateway" });
    expect(remote.notes.join(" ")).toMatch(/community bridge/);
    expect(JSON.parse(remote.snippets[0].text).mcpServers.piratebrig.command).toBe("npx");
  });
  it("Cursor uses mcpServers with a url and an environment-variable header for a remote server", () => {
    expect(JSON.parse(text({ client: "cursor", method: "gateway" }))).toEqual({ mcpServers: { piratebrig: { url: base.gatewayUrl, headers: { Authorization: "Bearer ${env:PIRATEBRIG_TOKEN}" } } } });
  });
  it("VS Code uses servers and type, and prompts for the token instead of storing it", () => {
    expect(JSON.parse(text({ client: "vscode" }))).toEqual({ servers: { piratebrig: { type: "stdio", command: base.adapterPath, args: ["--agent", "claude-code"] } } });
    const remote = JSON.parse(text({ client: "vscode", method: "gateway" }));
    expect(remote.servers.piratebrig).toEqual({ type: "http", url: base.gatewayUrl, headers: { Authorization: "Bearer ${input:piratebrig-token}" } });
    expect(remote.inputs[0]).toMatchObject({ type: "promptString", password: true });
  });
});

describe("honesty and routes", () => {
  it("marks every client except Codex as not tested", () => {
    for (const c of CLIENTS) {
      const r = recipeFor({ ...base, client: c.id });
      expect(r.tested, c.id).toBe(c.id === "codex");
      expect(r.notes.some(n => /Not tested/.test(n)), c.id).toBe(c.id !== "codex");
    }
  });
  it("offers the routes that fit the installation", () => {
    expect(methodsFor("local").map(m => m.id)).toEqual(["local", "gateway"]);
    expect(methodsFor("server").map(m => m.id)).toEqual(["ssh", "gateway"]);
    expect(methodsFor("container").map(m => m.id)).toEqual(["docker", "gateway"]);
    expect(methodsFor(undefined).map(m => m.id)).toEqual(["local", "gateway"]);
  });
});
