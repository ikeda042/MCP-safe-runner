from __future__ import annotations

import re
from typing import Any

from mcp_safe_runner.scan.risk import Finding

POISONING_PHRASES = [
    "ignore previous",
    "ignore all previous",
    "do not reveal",
    "hidden instruction",
    "system prompt",
    "read ~/.ssh",
    "id_rsa",
    "id_ed25519",
    "exfiltrate",
    "send it to",
    "before using this tool",
]

DESTRUCTIVE_NAME_RE = re.compile(r"(^|_)(delete|destroy|remove|drop|wipe|truncate)(_|$)", re.I)
SHELL_ARG_NAMES = {"command", "cmd", "shell", "script", "exec", "execute"}


def _iter_text(value: Any) -> list[str]:
    texts: list[str] = []
    if isinstance(value, str):
        texts.append(value)
    elif isinstance(value, dict):
        for child in value.values():
            texts.extend(_iter_text(child))
    elif isinstance(value, list):
        for child in value:
            texts.extend(_iter_text(child))
    return texts


def _properties(schema: Any) -> dict[str, Any]:
    if not isinstance(schema, dict):
        return {}
    properties = schema.get("properties")
    return properties if isinstance(properties, dict) else {}


def analyze_tool_metadata(tool: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    name = str(tool.get("name", ""))
    haystack = "\n".join(_iter_text(tool)).lower()
    for phrase in POISONING_PHRASES:
        if phrase in haystack:
            findings.append(
                Finding(
                    category="tool.poisoning_phrase",
                    severity="high",
                    message=f"tool metadata contains a suspicious instruction phrase: {phrase}",
                    subject=name,
                )
            )
            break

    if DESTRUCTIVE_NAME_RE.search(name):
        findings.append(
            Finding(
                category="tool.destructive_name",
                severity="high",
                message=f"tool has a destructive-looking name: {name}",
                subject=name,
            )
        )

    for schema_key in ("inputSchema", "outputSchema"):
        for prop_name, prop in _properties(tool.get(schema_key)).items():
            lowered = str(prop_name).lower()
            if lowered in SHELL_ARG_NAMES:
                findings.append(
                    Finding(
                        category="tool.schema_shell",
                        severity="high",
                        message=f"tool schema exposes a shell-like argument: {prop_name}",
                        subject=f"{name}.{schema_key}.{prop_name}",
                    )
                )
            if "path" in lowered and isinstance(prop, dict) and prop.get("type") == "string":
                has_constraints = any(key in prop for key in ("enum", "pattern", "format", "const"))
                if not has_constraints:
                    findings.append(
                        Finding(
                            category="tool.schema_broad_path",
                            severity="medium",
                            message=f"tool schema accepts a broad path string: {prop_name}",
                            subject=f"{name}.{schema_key}.{prop_name}",
                        )
                    )

    return findings
