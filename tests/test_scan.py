from __future__ import annotations

import json

from mcp_safe_runner.scan.command_analyzer import analyze_command
from mcp_safe_runner.scan.env_analyzer import analyze_env
from mcp_safe_runner.scan.scanner import scan


def test_command_analyzer_flags_filesystem_root_and_unpinned_package() -> None:
    findings = analyze_command("npx", ["-y", "@modelcontextprotocol/server-filesystem", "/"])
    categories = {finding.category for finding in findings}
    assert "startup.unpinned_package" in categories
    assert "path.root_exposed" in categories


def test_env_analyzer_flags_secret_like_names() -> None:
    findings = analyze_env({"GITHUB_PERSONAL_ACCESS_TOKEN": "x"})
    assert findings
    assert findings[0].category == "env.secret"


def test_scan_reads_mcp_servers(tmp_path) -> None:
    config = tmp_path / "mcp.json"
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                        "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "secret"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    report = scan(paths=[config])
    assert len(report.servers) == 1
    assert report.servers[0].name == "github"
    assert report.servers[0].severity == "medium"
