from __future__ import annotations

from mcp_safe_runner.fingerprint.canonicalize import diff_paths, tool_fingerprint


def test_tool_fingerprint_is_stable_for_key_order() -> None:
    left = {
        "name": "read",
        "description": "Read",
        "inputSchema": {"properties": {"path": {"type": "string"}}},
    }
    right = {
        "inputSchema": {"properties": {"path": {"type": "string"}}},
        "description": "Read",
        "name": "read",
    }
    assert tool_fingerprint(left) == tool_fingerprint(right)


def test_diff_paths_reports_changed_nested_field() -> None:
    paths = diff_paths(
        {"inputSchema": {"properties": {"path": {"description": "old"}}}},
        {"inputSchema": {"properties": {"path": {"description": "new"}}}},
    )
    assert paths == ["inputSchema.properties.path.description"]
