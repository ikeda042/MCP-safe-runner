from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp_safe_runner.locations import install_manifest_path


def timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")


def backup_path(path: Path) -> Path:
    return path.with_name(f"{path.name}.bak.mcp-safe-runner.{timestamp()}")


def create_backup(path: Path) -> Path:
    destination = backup_path(path)
    shutil.copy2(path, destination)
    return destination


def load_manifest() -> dict[str, Any]:
    path = install_manifest_path()
    if not path.exists():
        return {"installs": []}
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        return {"installs": []}
    data.setdefault("installs", [])
    return data


def save_manifest(data: dict[str, Any]) -> None:
    path = install_manifest_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)


def record_install(client: str, config_path: Path, backup: Path, launchers: list[Path]) -> None:
    manifest = load_manifest()
    manifest.setdefault("installs", []).append(
        {
            "client": client,
            "config_path": str(config_path),
            "backup_path": str(backup),
            "launchers": [str(path) for path in launchers],
            "installed_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    save_manifest(manifest)
