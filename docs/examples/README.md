# Client configuration examples

Settings for AI clients, with placeholders you replace. The portal's **Connect an AI client** page writes the same thing with your real paths and names filled in. A token is never put in these files: the gateway forms read it from an environment variable or a prompt.

| File | Client | Method |
|---|---|---|
| `codex-config.toml` | Codex CLI (`~/.codex/config.toml`, or `.codex/config.toml` in a trusted project) | local program; Docker and gateway variants in comments. Codex is the only client these settings have been run against. |
| `claude-code.mcp.json` | Claude Code (`.mcp.json` in a project) | local program, Docker, gateway |
| `cursor-mcp.json` | Cursor (`.cursor/mcp.json`) | local program, gateway |
| `vscode-mcp.json` | VS Code (`.vscode/mcp.json`) | local program, gateway |

The Claude Code, Cursor and VS Code files follow each client's published documentation and have not been run against the real clients. Replace `<path to piratebrig-mcp>` with where the adapter is installed, and `my-agent` with the agent's enrolled name.
