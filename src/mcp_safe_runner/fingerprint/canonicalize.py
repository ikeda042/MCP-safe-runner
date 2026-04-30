from __future__ import annotations

import hashlib
import json
from typing import Any

FINGERPRINT_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def canonical_tool(tool: dict[str, Any]) -> dict[str, Any]:
    return {field: tool.get(field) for field in FINGERPRINT_FIELDS if field in tool}


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def tool_fingerprint(tool: dict[str, Any]) -> str:
    digest = hashlib.sha256(canonical_json(canonical_tool(tool)).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def server_fingerprints(tools: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for tool in tools:
        name = str(tool.get("name", ""))
        if not name:
            continue
        result[name] = {
            "fingerprint": tool_fingerprint(tool),
            "metadata": canonical_tool(tool),
        }
    return result


def diff_paths(old: Any, new: Any, prefix: str = "") -> list[str]:
    if type(old) is not type(new):
        return [prefix or "$"]
    if isinstance(old, dict):
        paths: list[str] = []
        keys = sorted(set(old) | set(new))
        for key in keys:
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            if key not in old or key not in new:
                paths.append(child_prefix)
            else:
                paths.extend(diff_paths(old[key], new[key], child_prefix))
        return paths
    if isinstance(old, list):
        paths = []
        max_len = max(len(old), len(new))
        for index in range(max_len):
            child_prefix = f"{prefix}[{index}]"
            if index >= len(old) or index >= len(new):
                paths.append(child_prefix)
            else:
                paths.extend(diff_paths(old[index], new[index], child_prefix))
        return paths
    return [] if old == new else [prefix or "$"]
