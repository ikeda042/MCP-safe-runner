# Client configs

MCP Safe Runner discovers common MCP config locations for:

- Claude Desktop
- Claude Code
- Cursor
- VS Code
- Windsurf

`msr install --all` creates a backup before replacing each server command with an absolute launcher path.

`msr uninstall --all` restores the backup recorded in the local install manifest.

