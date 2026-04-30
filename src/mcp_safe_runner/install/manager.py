from __future__ import annotations

import difflib
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_safe_runner.install.backup import (
    create_backup,
    load_manifest,
    record_install,
    save_manifest,
)
from mcp_safe_runner.install.clients import client_paths
from mcp_safe_runner.install.launcher import launcher_path, write_launcher
from mcp_safe_runner.scan.config_discovery import mcp_servers, read_json


@dataclass(frozen=True)
class InstallPlan:
    client: str
    path: Path
    original: dict[str, Any]
    updated: dict[str, Any]
    servers: dict[str, dict[str, Any]]

    @property
    def changed(self) -> bool:
        return self.original != self.updated

    def diff(self) -> str:
        before = json.dumps(self.original, indent=2, sort_keys=True).splitlines(keepends=True)
        after = json.dumps(self.updated, indent=2, sort_keys=True).splitlines(keepends=True)
        return "".join(
            difflib.unified_diff(
                before,
                after,
                fromfile=str(self.path),
                tofile=f"{self.path} (mcp-safe-runner)",
            )
        )


def _is_wrapped(server_config: dict[str, Any]) -> bool:
    command = str(server_config.get("command", ""))
    try:
        return Path(command).resolve().is_relative_to(launcher_path("_", "_").parent.resolve())
    except Exception:
        return "mcp-safe-runner" in command


def build_install_plans(client: str | None = None, all_clients: bool = False) -> list[InstallPlan]:
    plans: list[InstallPlan] = []
    for client_name, path in client_paths(client=client, all_clients=all_clients):
        if not path.exists():
            continue
        original = read_json(path)
        updated = json.loads(json.dumps(original))
        servers = mcp_servers(updated)
        originals = mcp_servers(original)
        wrapped_servers: dict[str, dict[str, Any]] = {}
        for server_name, server_config in servers.items():
            if _is_wrapped(server_config):
                continue
            wrapped_servers[server_name] = originals[server_name]
            server_config["command"] = str(launcher_path(client_name, server_name))
            server_config["args"] = []
            server_config.pop("env", None)
        plans.append(
            InstallPlan(
                client=client_name,
                path=path,
                original=original,
                updated=updated,
                servers=wrapped_servers,
            )
        )
    return plans


def apply_install_plan(plan: InstallPlan) -> list[Path]:
    launchers = []
    for server_name, original_server in plan.servers.items():
        launchers.append(write_launcher(plan.client, server_name, original_server))
    backup = create_backup(plan.path)
    with plan.path.open("w", encoding="utf-8") as handle:
        json.dump(plan.updated, handle, indent=2, sort_keys=True)
        handle.write("\n")
    record_install(plan.client, plan.path, backup, launchers)
    return launchers


def restore(client: str | None = None, all_clients: bool = False) -> list[Path]:
    manifest = load_manifest()
    installs = manifest.get("installs", [])
    selected_clients = {name for name, _ in client_paths(client=client, all_clients=all_clients)}
    restored: list[Path] = []
    remaining = []
    for entry in reversed(installs):
        entry_client = entry.get("client")
        config_path = Path(str(entry.get("config_path", "")))
        backup_path = Path(str(entry.get("backup_path", "")))
        if entry_client not in selected_clients or config_path in restored:
            remaining.append(entry)
            continue
        if backup_path.exists():
            shutil.copy2(backup_path, config_path)
            restored.append(config_path)
        for launcher in entry.get("launchers", []):
            launcher_path_obj = Path(str(launcher))
            if launcher_path_obj.exists():
                launcher_path_obj.unlink()
    manifest["installs"] = list(reversed(remaining))
    save_manifest(manifest)
    return restored
