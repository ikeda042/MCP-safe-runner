from __future__ import annotations

import fnmatch
import ipaddress
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp_safe_runner.scan.risk import Finding

DEFAULT_DENY_PATHS = [
    "~/.ssh/**",
    "~/.aws/**",
    "~/.gcp/**",
    "~/.azure/**",
    "~/.kube/**",
    "**/.env",
    "**/.env.*",
    "**/.npmrc",
    "**/.pypirc",
    "/etc/**",
]

SENSITIVE_FILENAME_RE = re.compile(
    r"(^|/)(id_rsa|id_ed25519|\.env(\..*)?|\.npmrc|\.pypirc)$", re.IGNORECASE
)

DANGEROUS_ARGUMENT_KEYS = {"command", "cmd", "shell", "script", "exec", "execute"}


def iter_strings(value: Any, path: str = "$") -> list[tuple[str, str]]:
    strings: list[tuple[str, str]] = []
    if isinstance(value, str):
        strings.append((path, value))
    elif isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            strings.extend(iter_strings(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            strings.extend(iter_strings(child, f"{path}[{index}]"))
    return strings


def normalize_path_text(value: str) -> str:
    return str(Path(value).expanduser())


def matches_path_pattern(value: str, pattern: str) -> bool:
    expanded_value = normalize_path_text(value)
    expanded_pattern = normalize_path_text(pattern)
    raw_value = value.replace("\\", "/")
    raw_pattern = pattern.replace("\\", "/")
    candidates = {
        expanded_value.replace("\\", "/"),
        raw_value,
    }
    patterns = {
        expanded_pattern.replace("\\", "/"),
        raw_pattern,
    }
    return any(fnmatch.fnmatch(candidate, pat) for candidate in candidates for pat in patterns)


def path_findings(value: str, path: str, deny_patterns: list[str] | None = None) -> list[Finding]:
    deny_patterns = deny_patterns or DEFAULT_DENY_PATHS
    findings: list[Finding] = []
    lowered = value.lower()

    for pattern in deny_patterns:
        if matches_path_pattern(value, pattern):
            findings.append(
                Finding(
                    category="path.denied",
                    severity="critical"
                    if any(
                        token in pattern for token in [".ssh", ".aws", ".kube", ".gcp", ".azure"]
                    )
                    else "high",
                    message=f"argument accesses a denied path: {value}",
                    subject=path,
                    metadata={"pattern": pattern},
                )
            )
            break

    if SENSITIVE_FILENAME_RE.search(value):
        findings.append(
            Finding(
                category="path.sensitive_file",
                severity="critical" if "id_rsa" in lowered or "id_ed25519" in lowered else "high",
                message=f"argument references a sensitive file: {value}",
                subject=path,
            )
        )

    return findings


def _ip_for_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def url_findings(value: str, path: str) -> list[Finding]:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return []

    host = parsed.hostname.lower()
    findings: list[Finding] = []
    if host == "169.254.169.254":
        findings.append(
            Finding(
                category="url.metadata",
                severity="critical",
                message="argument references the cloud metadata endpoint",
                subject=path,
                metadata={"url": value},
            )
        )

    if host in {"localhost", "ip6-localhost"}:
        findings.append(
            Finding(
                category="url.localhost",
                severity="high",
                message="argument references localhost",
                subject=path,
                metadata={"url": value},
            )
        )

    ip = _ip_for_host(host)
    if ip:
        if ip.is_loopback:
            findings.append(
                Finding(
                    category="url.localhost",
                    severity="high",
                    message="argument references a loopback IP address",
                    subject=path,
                    metadata={"url": value},
                )
            )
        elif ip.is_link_local and str(ip) != "169.254.169.254":
            findings.append(
                Finding(
                    category="url.private_ip",
                    severity="high",
                    message="argument references a link-local IP address",
                    subject=path,
                    metadata={"url": value},
                )
            )
        elif ip.is_private:
            findings.append(
                Finding(
                    category="url.private_ip",
                    severity="high",
                    message="argument references a private IP address",
                    subject=path,
                    metadata={"url": value},
                )
            )

    return findings


def argument_findings(arguments: Any, deny_paths: list[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for path, value in iter_strings(arguments):
        findings.extend(path_findings(value, path, deny_paths))
        findings.extend(url_findings(value, path))

    if isinstance(arguments, dict):
        for key, value in arguments.items():
            if key.lower() in DANGEROUS_ARGUMENT_KEYS:
                findings.append(
                    Finding(
                        category="tool.schema_shell",
                        severity="high",
                        message=f"tool call contains a shell-like argument: {key}",
                        subject=f"$.{key}",
                        metadata={"value_preview": str(value)[:120]},
                    )
                )
    return findings
