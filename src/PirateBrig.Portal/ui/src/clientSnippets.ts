// What to paste into each AI client to reach PirateBrig. Pure text, so it is tested without a page.
//
// Rules this file keeps:
//  - a token is never part of any snippet: the client is told to take it from the environment or to ask for it;
//  - the agent name is checked against the broker's own pattern before it reaches any command line;
//  - only Codex CLI has been run against this project. The others follow each client's published documentation and
//    are shown as "not tested" so nobody takes them for more.

import { ID_PATTERN } from "./api";

export const SERVER_NAME = "piratebrig";
export const TOKEN_VARIABLE = "PIRATEBRIG_TOKEN";
export const TOKEN_PLACEHOLDER = "<paste the agent's token>";

export type ClientId = "claude-code" | "codex" | "claude-desktop" | "cursor" | "vscode" | "other";
export type MethodId = "local" | "ssh" | "docker" | "gateway";

export const CLIENTS: readonly { id: ClientId; label: string; tested: boolean }[] = [
  { id: "claude-code", label: "Claude Code", tested: false },
  { id: "codex", label: "Codex CLI", tested: true },
  { id: "claude-desktop", label: "Claude Desktop", tested: false },
  { id: "cursor", label: "Cursor", tested: false },
  { id: "vscode", label: "VS Code", tested: false },
  { id: "other", label: "Other clients", tested: false },
];

export type SnippetInput = {
  client: ClientId;
  method: MethodId;
  agent: string;
  /** Full path of the adapter program on the machine the client runs on (local method). */
  adapterPath: string;
  /** The address clients use for the gateway, ending in /mcp. */
  gatewayUrl: string;
  /** SSH target such as piratebrig-agent@host (ssh method). */
  sshTarget: string;
  /** Docker container name (docker method). */
  container: string;
};

export type Snippet = { title: string; where?: string; language: "shell" | "json" | "toml"; text: string };
export type Recipe = { snippets: Snippet[]; notes: string[]; tested: boolean; problem?: string };

/** The uid the image gives the adapter's account. Fixed by the broker's startup file in the image. */
export const DOCKER_AGENT_UID = 10004;
export const DOCKER_ADAPTER_PATH = "/opt/piratebrig/mcp/piratebrig-mcp";

type Launch = { command: string; args: string[] };

export function validAgentName(name: string): boolean {
  return ID_PATTERN.test(name);
}

function shellWord(s: string): string {
  return /[\s"'`$&|;<>()*?\\]/.test(s) ? `"${s.replace(/(["`$])/g, "\\$1")}"` : s;
}

/** The program a client starts for the local, ssh and docker methods. Null for the gateway. */
export function launchFor(i: SnippetInput): Launch | null {
  switch (i.method) {
    case "local": return { command: i.adapterPath, args: ["--agent", i.agent] };
    case "ssh": return { command: "ssh", args: [i.sshTarget] };
    // -i keeps stdin open for the protocol. -t must never be used: stdout carries the protocol and a terminal would corrupt it.
    case "docker": return { command: "docker", args: ["exec", "-i", "-u", String(DOCKER_AGENT_UID), i.container, DOCKER_ADAPTER_PATH, "--agent", i.agent] };
    default: return null;
  }
}

const json = (v: unknown) => JSON.stringify(v, null, 2);
const tomlString = (s: string) => JSON.stringify(s); // a JSON string is a valid TOML basic string

export function recipeFor(i: SnippetInput): Recipe {
  const client = CLIENTS.find(c => c.id === i.client)!;
  const base: Recipe = { snippets: [], notes: [], tested: client.tested };
  if (!validAgentName(i.agent)) return { ...base, problem: "The agent name must be 2 to 63 lower-case letters, digits or dashes, starting with a letter or digit." };
  const launch = launchFor(i);
  if (launch === null && !/^https:\/\/[^\s"'\\]+\/mcp$/.test(i.gatewayUrl)) return { ...base, problem: "The gateway address must start with https:// and end with /mcp." };
  if (launch?.command === "ssh" && !/^[A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+$/.test(i.sshTarget)) return { ...base, problem: "The SSH target must look like account@host." };
  if (launch?.command === "docker" && !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(i.container)) return { ...base, problem: "The container name may only contain letters, digits, dots, dashes and underscores." };
  if (i.method === "local" && !i.adapterPath.trim()) return { ...base, problem: "The adapter path is not known yet. Enter where piratebrig-mcp is installed." };

  const remote = launch === null;
  const url = i.gatewayUrl;
  const notes = [...base.notes];
  if (remote) notes.push("The token is the agent's secret. It is shown once when the agent is enrolled; keep it in an environment variable or a password prompt, not in a file you commit.");
  if (i.method === "docker") notes.push("Use -i and never -t: the program talks to the client over standard input and output, and a terminal would corrupt that.");
  if (i.method === "ssh") notes.push("The account on the server must have its forced command set to the adapter for this agent, and its token file saved (see Over SSH on the AI clients page).");

  const snippets: Snippet[] = [];
  switch (i.client) {
    case "claude-code": {
      snippets.push(remote
        ? { title: "Add it with the claude command", language: "shell", text: `claude mcp add --transport http ${SERVER_NAME} ${url} --header "Authorization: Bearer ${TOKEN_PLACEHOLDER}"` }
        : { title: "Add it with the claude command", language: "shell", text: `claude mcp add ${SERVER_NAME} -- ${[launch!.command, ...launch!.args].map(shellWord).join(" ")}` });
      notes.push("Add `--scope user` to make it available in every folder, or `--scope project` to write a shared `.mcp.json` (do not put a token in a shared file). Check it with `claude mcp list`.");
      break;
    }
    case "codex": {
      if (remote) {
        snippets.push({ title: "Add it with the codex command", language: "shell", text: `codex mcp add ${SERVER_NAME} --url ${url} --bearer-token-env-var ${TOKEN_VARIABLE}` });
        snippets.push({ title: "Or put it in config.toml", where: "~/.codex/config.toml (or .codex/config.toml in a trusted project)", language: "toml", text: `[mcp_servers.${SERVER_NAME}]\nurl = ${tomlString(url)}\nbearer_token_env_var = ${tomlString(TOKEN_VARIABLE)}` });
        notes.push(`Export ${TOKEN_VARIABLE} in the shell that starts Codex.`);
      } else {
        snippets.push({ title: "Add it with the codex command", language: "shell", text: `codex mcp add ${SERVER_NAME} -- ${[launch!.command, ...launch!.args].map(shellWord).join(" ")}` });
        snippets.push({ title: "Or put it in config.toml", where: "~/.codex/config.toml (or .codex/config.toml in a trusted project)", language: "toml", text: `[mcp_servers.${SERVER_NAME}]\ncommand = ${tomlString(launch!.command)}\nargs = [${launch!.args.map(tomlString).join(", ")}]` });
      }
      break;
    }
    case "claude-desktop": {
      const where = "Settings, Developer, Edit Config (Windows: %APPDATA%\\Claude\\claude_desktop_config.json; macOS: ~/Library/Application Support/Claude/claude_desktop_config.json)";
      if (remote) {
        snippets.push({ title: "Through a local bridge", where, language: "json", text: json({ mcpServers: { [SERVER_NAME]: { command: "npx", args: ["-y", "mcp-remote", url, "--header", `Authorization: Bearer \${${TOKEN_VARIABLE}}`], env: { [TOKEN_VARIABLE]: TOKEN_PLACEHOLDER } } } }) });
        notes.push("Claude Desktop's config file starts local programs only. A remote server is normally added as a custom connector, which signs in with OAuth; PirateBrig's gateway uses a bearer token instead. The snippet uses mcp-remote, a community bridge that PirateBrig does not ship or review. If you would rather not run it, use the local program or the Docker method.");
      } else {
        snippets.push({ title: "Add the server", where, language: "json", text: json({ mcpServers: { [SERVER_NAME]: { command: launch!.command, args: launch!.args } } }) });
      }
      notes.push("If the file already has an `mcpServers` object, add the piratebrig entry inside it. Quit Claude Desktop completely and start it again afterwards.");
      break;
    }
    case "cursor": {
      snippets.push({
        title: "Add the server", where: ".cursor/mcp.json in a project, or ~/.cursor/mcp.json for every project", language: "json",
        text: json({ mcpServers: { [SERVER_NAME]: remote ? { url, headers: { Authorization: `Bearer \${env:${TOKEN_VARIABLE}}` } } : { command: launch!.command, args: launch!.args } } }),
      });
      if (remote) notes.push(`Set ${TOKEN_VARIABLE} in the environment Cursor starts from.`);
      break;
    }
    case "vscode": {
      snippets.push({
        title: "Add the server", where: ".vscode/mcp.json in a workspace, or the \"MCP: Open User Configuration\" command", language: "json",
        text: json(remote
          ? { servers: { [SERVER_NAME]: { type: "http", url, headers: { Authorization: "Bearer ${input:piratebrig-token}" } } }, inputs: [{ type: "promptString", id: "piratebrig-token", description: "PirateBrig agent token", password: true }] }
          : { servers: { [SERVER_NAME]: { type: "stdio", command: launch!.command, args: launch!.args } } }),
      });
      notes.push("VS Code's top-level key is `servers`, not `mcpServers`, and it needs `type`.");
      break;
    }
    case "other": {
      snippets.push(remote
        ? { title: "What to enter", language: "shell", text: `Transport: Streamable HTTP\nURL: ${url}\nHeader: Authorization: Bearer ${TOKEN_PLACEHOLDER}` }
        : { title: "What to enter", language: "shell", text: `Transport: stdio\nCommand: ${launch!.command}\nArguments: ${launch!.args.map(shellWord).join(" ")}` });
      notes.push("Most MCP clients accept either a command with arguments (a local program) or a URL with headers (a remote server). Use whichever form matches the method you chose.");
      break;
    }
  }
  if (!client.tested) notes.push("Not tested with this client. These steps follow the client's own documentation; if they differ in your version, trust the client's documentation.");
  return { snippets, notes, tested: client.tested };
}

/** Methods that make sense for the way this portal is installed. */
export function methodsFor(mode: string | undefined): readonly { id: MethodId; label: string; blurb: string }[] {
  const gateway = { id: "gateway" as const, label: "HTTPS gateway", blurb: "A remote client sends the agent's token over HTTPS. Works for any client that speaks HTTP." };
  if (mode === "container") return [{ id: "docker", label: "Docker exec", blurb: "The client starts the adapter inside the container. It needs access to the Docker daemon on this machine." }, gateway];
  if (mode === "server") return [{ id: "ssh", label: "SSH", blurb: "The client logs in as a restricted account that can only run the adapter. Nothing new listens on the network." }, gateway];
  return [{ id: "local", label: "Local program", blurb: "The client starts the adapter on this PC. Nothing listens on the network." }, gateway];
}
