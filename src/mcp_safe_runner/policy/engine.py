from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

from mcp_safe_runner.fingerprint.canonicalize import diff_paths, server_fingerprints
from mcp_safe_runner.fingerprint.store import FingerprintStore
from mcp_safe_runner.policy.matchers import DEFAULT_DENY_PATHS, argument_findings
from mcp_safe_runner.policy.model import Policy, load_policy
from mcp_safe_runner.proxy.tool_interceptor import analyze_tool_metadata
from mcp_safe_runner.scan.env_analyzer import is_secret_env_name
from mcp_safe_runner.scan.risk import Finding
from mcp_safe_runner.severity import severity_gte


@dataclass(frozen=True)
class Decision:
    action: str
    reasons: list[str]
    findings: list[Finding]

    @property
    def blocked(self) -> bool:
        return self.action == "block"

    @property
    def warned(self) -> bool:
        return self.action == "warn"


class PolicyEngine:
    def __init__(self, policy: Policy | None = None, store: FingerprintStore | None = None) -> None:
        self.policy = policy or load_policy()
        self.store = store or FingerprintStore()

    def child_env(self, server: str, inherited: dict[str, str] | None = None) -> dict[str, str]:
        inherited = dict(inherited or os.environ)
        server_policy = self.policy.server(server)
        raw_env_policy = server_policy.get("env")
        env_policy: dict[str, Any] = raw_env_policy if isinstance(raw_env_policy, dict) else {}
        allowed = set(env_policy.get("allow") or [])
        result: dict[str, str] = {}
        safe_baseline = {
            "HOME",
            "PATH",
            "SHELL",
            "TMPDIR",
            "TEMP",
            "TMP",
            "LANG",
            "LC_ALL",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "REQUESTS_CA_BUNDLE",
        }
        for key, value in inherited.items():
            if key in safe_baseline or key in allowed or not is_secret_env_name(key):
                result[key] = value
        return result

    def check_tools_list(self, server: str, tools: list[dict[str, Any]]) -> Decision:
        fingerprints = server_fingerprints(tools)
        metadata_findings = []
        for tool in tools:
            metadata_findings.extend(analyze_tool_metadata(tool))

        high_metadata = [
            finding for finding in metadata_findings if severity_gte(finding.severity, "high")
        ]
        if high_metadata and self.policy.default_action("high_risk_call") == "block":
            high_reasons = [finding.message for finding in high_metadata]
            self.store.put_pending(server, fingerprints, high_reasons)
            return Decision("block", high_reasons, metadata_findings)

        approved = self.store.approved(server)
        if not approved:
            reason = f"new MCP server requires review: {server}"
            self.store.put_pending(server, fingerprints, [reason])
            if self.policy.default_action("unknown_server") == "block":
                return Decision("block", [reason], metadata_findings)
            return Decision(
                self.policy.default_action("unknown_server"), [reason], metadata_findings
            )

        approved_tools = approved.get("tools", {})
        changed_fields: dict[str, list[str]] = {}
        reasons: list[str] = []
        for name, current in fingerprints.items():
            previous = approved_tools.get(name)
            if previous is None:
                changed_fields[name] = ["<new tool>"]
                reasons.append(f"new tool appeared: {name}")
            elif previous.get("fingerprint") != current.get("fingerprint"):
                fields = diff_paths(previous.get("metadata"), current.get("metadata"))
                changed_fields[name] = fields
                reasons.append(f"tool metadata changed: {name}")

        for name in approved_tools:
            if name not in fingerprints:
                changed_fields[name] = ["<removed tool>"]
                reasons.append(f"tool disappeared: {name}")

        if reasons:
            self.store.put_pending(server, fingerprints, reasons, changed_fields)
            action = self.policy.default_action("unknown_tool_change")
            return Decision(action, reasons, metadata_findings)

        if metadata_findings and self.policy.default_action("medium_risk_call") == "warn":
            return Decision(
                "warn", [finding.message for finding in metadata_findings], metadata_findings
            )
        return Decision("allow", [], metadata_findings)

    def _tool_policy_action(self, server: str, tool_name: str) -> str | None:
        server_policy = self.policy.server(server)
        rules = server_policy.get("tools") or []
        if not isinstance(rules, list):
            return None
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            match = rule.get("match") or {}
            if not isinstance(match, dict):
                continue
            name_regex = match.get("name_regex")
            if isinstance(name_regex, str) and re.search(name_regex, tool_name):
                return str(rule.get("action", "allow")).lower()
        return None

    def _deny_paths(self, server: str) -> list[str]:
        server_policy = self.policy.server(server)
        raw_args_policy = server_policy.get("args")
        args_policy: dict[str, Any] = raw_args_policy if isinstance(raw_args_policy, dict) else {}
        raw_filesystem_policy = server_policy.get("filesystem")
        filesystem_policy: dict[str, Any] = (
            raw_filesystem_policy if isinstance(raw_filesystem_policy, dict) else {}
        )
        deny = args_policy.get("deny_paths") or filesystem_policy.get("deny") or DEFAULT_DENY_PATHS
        return [str(item) for item in deny]

    def check_tool_call(self, server: str, tool_name: str, arguments: Any) -> Decision:
        explicit_action = self._tool_policy_action(server, tool_name)
        findings = argument_findings(arguments, deny_paths=self._deny_paths(server))
        reasons = [
            finding.message for finding in findings if severity_gte(finding.severity, "high")
        ]

        destructive = re.search(
            r"(^|_)(delete|destroy|remove|drop|wipe|truncate)(_|$)", tool_name, re.I
        )
        if destructive and explicit_action is None:
            finding = Finding(
                category="tool.destructive_name",
                severity="high",
                message=f"destructive-looking tool call is blocked by default: {tool_name}",
                subject=tool_name,
            )
            findings.append(finding)
            reasons.append(finding.message)

        if explicit_action == "allow":
            return Decision("allow", [], findings)
        if explicit_action == "block":
            reasons.append(f"tool policy blocks {tool_name}")
            return Decision("block", reasons, findings)
        if explicit_action == "warn" and not reasons:
            return Decision("warn", [f"tool policy warns for {tool_name}"], findings)

        if reasons and self.policy.default_action("high_risk_call") == "block":
            return Decision("block", reasons, findings)
        if findings and self.policy.default_action("medium_risk_call") == "warn":
            return Decision("warn", [finding.message for finding in findings], findings)
        return Decision(self.policy.default_action("tool_call"), reasons, findings)
