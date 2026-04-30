from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from mcp_safe_runner.locations import policy_path

DEFAULT_POLICY: dict[str, Any] = {
    "version": 1,
    "defaults": {
        "unknown_server": "block",
        "unknown_tool_change": "block",
        "tool_call": "allow",
        "high_risk_call": "block",
        "medium_risk_call": "warn",
    },
    "privacy": {
        "telemetry": False,
        "redact_secrets": True,
        "audit_log": True,
    },
    "servers": {
        "github": {
            "command": {
                "allow": [
                    {"argv": ["npx", "-y", "@modelcontextprotocol/server-github"]},
                ],
                "warn_if_unpinned": True,
            },
            "env": {
                "allow": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
                "redact": True,
            },
            "tools": [
                {"match": {"name_regex": "^(list|get|search)_"}, "action": "allow"},
                {"match": {"name_regex": "^(create|update|merge)_"}, "action": "warn"},
                {"match": {"name_regex": "^(delete|destroy|remove)_"}, "action": "block"},
            ],
            "args": {
                "deny_paths": [
                    "~/.ssh/**",
                    "~/.aws/**",
                    "~/.kube/**",
                    "**/.env",
                    "/etc/**",
                ],
                "deny_urls": [
                    "http://169.254.169.254/**",
                    "http://127.0.0.1/**",
                    "http://localhost/**",
                    "http://10.0.0.0/8",
                    "http://192.168.0.0/16",
                ],
            },
        },
        "filesystem": {
            "command": {
                "allow": [
                    {"argv": ["npx", "-y", "@modelcontextprotocol/server-filesystem"]},
                ],
            },
            "filesystem": {
                "allow_read": ["${workspace}"],
                "allow_write": ["${workspace}"],
                "deny": ["~/.ssh/**", "~/.aws/**", "~/.kube/**", "**/.env"],
            },
        },
    },
}


class Policy:
    def __init__(self, data: dict[str, Any], source: Path | None = None) -> None:
        self.data = data
        self.source = source

    @property
    def defaults(self) -> dict[str, Any]:
        defaults = DEFAULT_POLICY["defaults"].copy()
        defaults.update(self.data.get("defaults") or {})
        return defaults

    @property
    def privacy(self) -> dict[str, Any]:
        privacy = DEFAULT_POLICY["privacy"].copy()
        privacy.update(self.data.get("privacy") or {})
        return privacy

    def server(self, name: str) -> dict[str, Any]:
        servers = self.data.get("servers") or {}
        value = servers.get(name) or {}
        return value if isinstance(value, dict) else {}

    def default_action(self, name: str) -> str:
        return str(self.defaults.get(name, "allow")).lower()


def load_policy(path: Path | None = None) -> Policy:
    selected = path or policy_path()
    if not selected.exists():
        return Policy(DEFAULT_POLICY.copy(), source=None)
    with selected.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{selected} does not contain a YAML object")
    merged = DEFAULT_POLICY.copy()
    merged.update(data)
    return Policy(merged, source=selected)


def write_default_policy(path: Path | None = None, overwrite: bool = False) -> Path:
    selected = path or policy_path()
    selected.parent.mkdir(parents=True, exist_ok=True)
    if selected.exists() and not overwrite:
        raise FileExistsError(selected)
    with selected.open("w", encoding="utf-8") as handle:
        yaml.safe_dump(DEFAULT_POLICY, handle, sort_keys=False)
    return selected
