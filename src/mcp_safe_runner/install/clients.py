from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ClientDefinition:
    name: str
    display_name: str
    paths: tuple[Path, ...]


def _home(path: str) -> Path:
    return Path(path).expanduser()


CLIENTS: dict[str, ClientDefinition] = {
    "claude-desktop": ClientDefinition(
        name="claude-desktop",
        display_name="Claude Desktop",
        paths=(
            _home("~/Library/Application Support/Claude/claude_desktop_config.json"),
            _home("~/.config/Claude/claude_desktop_config.json"),
        ),
    ),
    "claude-code": ClientDefinition(
        name="claude-code",
        display_name="Claude Code",
        paths=(
            _home("~/.claude.json"),
            _home("~/.claude/mcp.json"),
        ),
    ),
    "cursor": ClientDefinition(
        name="cursor",
        display_name="Cursor",
        paths=(
            _home("~/.cursor/mcp.json"),
            _home("~/Library/Application Support/Cursor/User/mcp.json"),
        ),
    ),
    "vscode": ClientDefinition(
        name="vscode",
        display_name="VS Code",
        paths=(
            _home("~/Library/Application Support/Code/User/mcp.json"),
            Path.cwd() / ".vscode" / "mcp.json",
        ),
    ),
    "windsurf": ClientDefinition(
        name="windsurf",
        display_name="Windsurf",
        paths=(
            _home("~/.codeium/windsurf/mcp_config.json"),
            _home("~/Library/Application Support/Windsurf/User/mcp.json"),
        ),
    ),
}


def known_client_names() -> list[str]:
    return sorted(CLIENTS)


def client_paths(client: str | None = None, all_clients: bool = False) -> list[tuple[str, Path]]:
    selected: list[ClientDefinition]
    if all_clients or client is None:
        selected = [CLIENTS[name] for name in known_client_names()]
    else:
        if client not in CLIENTS:
            raise ValueError(f"unknown client: {client}")
        selected = [CLIENTS[client]]

    paths: list[tuple[str, Path]] = []
    for definition in selected:
        for path in definition.paths:
            paths.append((definition.name, path))
    return paths
