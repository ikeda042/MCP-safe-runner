from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from mcp_safe_runner.audit.redact import redact_value
from mcp_safe_runner.locations import audit_log_path


class AuditLogger:
    def __init__(self, enabled: bool = True, redact: bool = True) -> None:
        self.enabled = enabled
        self.redact = redact
        self.path = audit_log_path()

    def event(self, event_type: str, **payload: Any) -> None:
        if not self.enabled:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event_type,
            **payload,
        }
        if self.redact:
            data = redact_value(data)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(data, sort_keys=True) + "\n")
