from __future__ import annotations

from typing import Any

from mcp_safe_runner.scan.env_analyzer import is_secret_env_name

REDACTION = "[redacted]"


def redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, child in value.items():
            if is_secret_env_name(str(key)):
                redacted[str(key)] = REDACTION
            else:
                redacted[str(key)] = redact_value(child)
        return redacted
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return value
