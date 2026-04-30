from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp_safe_runner.locations import fingerprint_store_path


class FingerprintStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or fingerprint_store_path()
        self.data = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"approved": {}, "pending": {}}
        with self.path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            return {"approved": {}, "pending": {}}
        data.setdefault("approved", {})
        data.setdefault("pending", {})
        return data

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=2, sort_keys=True)

    def approved(self, server: str) -> dict[str, Any] | None:
        value = self.data.get("approved", {}).get(server)
        return value if isinstance(value, dict) else None

    def pending(self, server: str | None = None) -> dict[str, Any]:
        pending = self.data.get("pending", {})
        if server is None:
            return pending if isinstance(pending, dict) else {}
        value = pending.get(server)
        return value if isinstance(value, dict) else {}

    def put_pending(
        self,
        server: str,
        fingerprints: dict[str, Any],
        reasons: list[str],
        changed_fields: dict[str, list[str]] | None = None,
    ) -> None:
        self.data.setdefault("pending", {})[server] = {
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "tools": fingerprints,
            "reasons": reasons,
            "changed_fields": changed_fields or {},
        }
        self.save()

    def approve(self, server: str) -> bool:
        pending = self.pending(server)
        if not pending:
            return False
        self.data.setdefault("approved", {})[server] = {
            "approved_at": datetime.now(timezone.utc).isoformat(),
            "tools": pending.get("tools", {}),
        }
        self.data.setdefault("pending", {}).pop(server, None)
        self.save()
        return True
