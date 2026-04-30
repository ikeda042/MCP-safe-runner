from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_safe_runner.install.clients import client_paths


@dataclass(frozen=True)
class DiscoveredConfig:
    client: str
    path: Path
    data: dict[str, Any]


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} does not contain a JSON object")
    return data


def mcp_servers(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw = data.get("mcpServers")
    if raw is None:
        raw = data.get("servers")
    if not isinstance(raw, dict):
        return {}
    servers: dict[str, dict[str, Any]] = {}
    for name, value in raw.items():
        if isinstance(name, str) and isinstance(value, dict):
            servers[name] = value
    return servers


def discover_configs(
    paths: list[Path] | None = None, client: str | None = None, all_clients: bool = True
) -> list[DiscoveredConfig]:
    candidates: list[tuple[str, Path]]
    if paths:
        candidates = [("custom", path.expanduser()) for path in paths]
    else:
        candidates = client_paths(client=client, all_clients=all_clients)
        local_candidates = [
            Path.cwd() / ".mcp.json",
            Path.cwd() / "mcp.json",
            Path.cwd() / ".cursor" / "mcp.json",
            Path.cwd() / ".vscode" / "mcp.json",
        ]
        candidates.extend(("local", path) for path in local_candidates)

    seen: set[Path] = set()
    discovered: list[DiscoveredConfig] = []
    for client_name, path in candidates:
        resolved = path.expanduser()
        if resolved in seen or not resolved.exists():
            continue
        seen.add(resolved)
        discovered.append(
            DiscoveredConfig(client=client_name, path=resolved, data=read_json(resolved))
        )
    return discovered
