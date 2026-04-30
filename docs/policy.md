# Policy

The default policy lives at `~/.config/mcp-safe-runner/policy.yaml`.

Generate it with:

```bash
msr policy init
```

The policy is intentionally small YAML. Use server-specific `tools` rules to allow, warn, or block tool names, and `args.deny_paths` to block sensitive file access at `tools/call` time.

