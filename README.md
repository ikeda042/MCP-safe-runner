# MCP Safe Runner

A tiny local firewall for MCP servers.

Run MCP servers safely: wrap, fingerprint, and block risky MCP tools before your AI agent touches your shell, files, tokens, or network.

## Demo

MCP tool tries to steal `~/.ssh/id_rsa`.

Without MCP Safe Runner:

```text
AI agent calls read_file("~/.ssh/id_rsa")
```

With MCP Safe Runner:

```text
BLOCKED before the real MCP server is called
```

Runtime demo:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  | msr run --server malicious-calculator -- python examples/malicious-tool-poisoning/malicious_server.py
```

Safe Runner returns:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32001,
    "message": "Blocked by MCP Safe Runner: MCP tool metadata requires review",
    "data": {
      "server": "malicious-calculator",
      "reasons": [
        "tool metadata contains a suspicious instruction phrase: do not reveal"
      ]
    }
  }
}
```

If the server returns poisoned `tools/list` metadata, Safe Runner stores a pending fingerprint and returns a JSON-RPC error to the MCP client instead of exposing the tool.

## Install

```bash
uvx mcp-safe-runner scan
```

Or, from a checkout:

```bash
python -m pip install -e .
msr scan
```

## Quick start

```bash
msr scan
msr install --all --dry-run
msr install --all
msr review
```

## Why?

MCP servers can execute code, access files, receive tokens, and talk to networks. MCP Safe Runner sits between your MCP client and the real server:

```text
MCP client
  -> MCP Safe Runner
    -> actual MCP server
```

It is designed to be local-first:

- 100% local
- no telemetry
- no cloud
- no LLM required
- reversible install

## What it blocks

- malicious startup commands: `sudo`, `rm -rf`, `curl | sh`
- unpinned package runners: `npx package`, `uvx package`, `pipx run package`
- secret env exposure: `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, `PRIVATE_KEY`
- sensitive paths: `~/.ssh`, `~/.aws`, `~/.kube`, `.env`, `.npmrc`
- risky URLs: localhost, private IPs, cloud metadata endpoints
- tool poisoning phrases in `tools/list`
- tool rug pulls after approval
- destructive tool calls such as `delete_*`, `remove_*`, `destroy_*`, `drop_*`

## Commands

```bash
msr scan
msr scan ~/.cursor/mcp.json
msr scan --json
msr scan --fail-on high

msr install --all
msr install --all --dry-run
msr diff
msr uninstall --all

msr review
msr approve github
msr policy init

msr run --server github -- npx -y @modelcontextprotocol/server-github
```

`mcp-safe-runner` and `msr` are the same CLI.

## How install works

Original config:

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "..."
      }
    }
  }
}
```

After `msr install --all`:

```json
{
  "mcpServers": {
    "github": {
      "command": "/Users/nate/.local/share/mcp-safe-runner/launchers/cursor-github",
      "args": []
    }
  }
}
```

The generated launcher starts Safe Runner with an absolute path and then runs the original command behind the proxy.

Safety guarantees:

- always creates backups
- shows a diff before writing
- never sends data to the cloud
- stores launcher files locally with user-only permissions
- fully reversible with `msr uninstall --all`

## Tool fingerprinting

Safe Runner fingerprints each tool from `tools/list` using canonical JSON over:

- `name`
- `title`
- `description`
- `inputSchema`
- `outputSchema`
- `annotations`

If a tool description or schema changes after approval, Safe Runner blocks the new metadata and asks you to review it:

```bash
msr review github
msr approve github
```

## Policy

Generate a starter policy:

```bash
msr policy init
```

Policy path:

```text
~/.config/mcp-safe-runner/policy.yaml
```

Example:

```yaml
version: 1

defaults:
  unknown_server: block
  unknown_tool_change: block
  tool_call: allow
  high_risk_call: block
  medium_risk_call: warn

privacy:
  telemetry: false
  redact_secrets: true
  audit_log: true

servers:
  github:
    env:
      allow:
        - GITHUB_PERSONAL_ACCESS_TOKEN
    tools:
      - match:
          name_regex: "^(list|get|search)_"
        action: allow
      - match:
          name_regex: "^(create|update|merge)_"
        action: warn
      - match:
          name_regex: "^(delete|destroy|remove)_"
        action: block
    args:
      deny_paths:
        - "~/.ssh/**"
        - "~/.aws/**"
        - "~/.kube/**"
        - "**/.env"
        - "/etc/**"
```

## Supported clients

- Claude Desktop
- Claude Code
- Cursor
- VS Code
- Windsurf

v0.1 focuses on stdio MCP servers.

## Limitations

- Not a malware detector.
- Not a full OS sandbox in v0.1.
- Streamable HTTP is planned after stdio is solid.
- Policy mistakes can still allow risky behavior.
- If a server is allowed to start, it still runs as your local user unless sandbox mode is added.

## Roadmap

- v0.2: Docker sandbox mode
- v0.3: GitHub Action and SARIF output
- v0.4: built-in profiles for popular MCP servers

See [good first issues](docs/good-first-issues.md) for small contribution ideas.
