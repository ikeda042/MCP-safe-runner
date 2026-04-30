from __future__ import annotations

import re

from mcp_safe_runner.scan.risk import Finding

SECRET_ENV_RE = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH)",
    re.IGNORECASE,
)


def is_secret_env_name(name: str) -> bool:
    return SECRET_ENV_RE.search(name) is not None


def analyze_env(env: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for name in sorted(env):
        if is_secret_env_name(name):
            findings.append(
                Finding(
                    category="env.secret",
                    severity="medium",
                    message=f"secret-like environment variable is passed to the server: {name}",
                    subject=name,
                )
            )
    return findings
