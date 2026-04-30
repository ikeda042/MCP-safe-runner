from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_safe_runner.scan.command_analyzer import analyze_command
from mcp_safe_runner.scan.config_discovery import DiscoveredConfig, discover_configs, mcp_servers
from mcp_safe_runner.scan.env_analyzer import analyze_env
from mcp_safe_runner.scan.risk import Finding, highest_severity


@dataclass(frozen=True)
class ServerReport:
    client: str
    config_path: Path
    name: str
    command: str
    args: list[str]
    env: dict[str, str]
    findings: list[Finding]

    @property
    def severity(self) -> str:
        return highest_severity(self.findings)

    @property
    def command_line(self) -> str:
        return " ".join([self.command, *self.args]).strip()

    def as_dict(self) -> dict[str, Any]:
        return {
            "client": self.client,
            "config_path": str(self.config_path),
            "name": self.name,
            "severity": self.severity,
            "command": self.command,
            "args": self.args,
            "env_keys": sorted(self.env),
            "findings": [finding.as_dict() for finding in self.findings],
        }


@dataclass(frozen=True)
class ScanReport:
    configs: list[DiscoveredConfig]
    servers: list[ServerReport]

    def as_dict(self) -> dict[str, Any]:
        return {
            "configs": [{"client": item.client, "path": str(item.path)} for item in self.configs],
            "servers": [server.as_dict() for server in self.servers],
        }


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _string_env(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key): str(item) for key, item in value.items()}


def scan(
    paths: list[Path] | None = None, client: str | None = None, all_clients: bool = True
) -> ScanReport:
    configs = discover_configs(paths=paths, client=client, all_clients=all_clients)
    reports: list[ServerReport] = []
    for config in configs:
        for name, server in mcp_servers(config.data).items():
            command = str(server.get("command", ""))
            args = _string_list(server.get("args", []))
            env = _string_env(server.get("env", {}))
            findings = []
            if command:
                findings.extend(analyze_command(command, args))
            else:
                findings.append(
                    Finding(
                        category="startup.missing_command",
                        severity="high",
                        message="server has no startup command",
                    )
                )
            findings.extend(analyze_env(env))
            reports.append(
                ServerReport(
                    client=config.client,
                    config_path=config.path,
                    name=name,
                    command=command,
                    args=args,
                    env=env,
                    findings=findings,
                )
            )
    return ScanReport(configs=configs, servers=reports)
