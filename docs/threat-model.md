# Threat model

MCP Safe Runner focuses on local stdio MCP servers launched by desktop or coding agents.

It is designed to reduce these risks:

- risky startup commands such as `sudo`, `rm -rf`, or `curl | sh`
- secret environment variables passed into untrusted MCP servers
- tool poisoning in `tools/list` metadata
- rug pulls where a previously approved tool description or schema changes
- `tools/call` arguments that reference sensitive files, localhost, private IPs, or metadata endpoints

It is not a full malware detector and v0.1 is not an OS sandbox. If a server is allowed to start, its own process still runs with the operating-system privileges of the user unless a future sandbox mode is enabled.

