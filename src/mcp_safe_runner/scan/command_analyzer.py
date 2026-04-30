from __future__ import annotations

import re
import shlex
from pathlib import Path

from mcp_safe_runner.policy.matchers import path_findings, url_findings
from mcp_safe_runner.scan.risk import Finding

SHELL_META_RE = re.compile(r"(&&|\|\||;|`|\$\(|\|)")
CURL_PIPE_SHELL_RE = re.compile(r"\b(curl|wget)\b.+\|.+\b(sh|bash|zsh|pwsh|powershell)\b", re.I)
RM_RF_RE = re.compile(r"\brm\b.+-[a-zA-Z]*r[a-zA-Z]*f|\brm\b.+-[a-zA-Z]*f[a-zA-Z]*r", re.I)


def _base_command(command: str) -> str:
    return Path(command).name.lower()


def _render(argv: list[str]) -> str:
    try:
        return shlex.join(argv)
    except Exception:
        return " ".join(argv)


def _first_package_after_flags(argv: list[str], runner: str) -> str | None:
    if runner == "pipx":
        try:
            run_index = argv.index("run")
        except ValueError:
            return None
        candidates = argv[run_index + 1 :]
    else:
        candidates = argv[1:]

    skip_next = False
    options_with_values = {"--package", "--from", "--python", "-p"}
    for token in candidates:
        if skip_next:
            skip_next = False
            continue
        if token in options_with_values:
            skip_next = True
            continue
        if token.startswith("-"):
            continue
        return token
    return None


def _is_pinned_package(package: str) -> bool:
    if "://" in package or package.startswith(("git+", "file:")):
        return True
    if package.startswith("@"):
        return re.match(r"^@[^/]+/[^@]+@[^@]+$", package) is not None
    return "@" in package and not package.endswith("@")


def analyze_command(command: str, args: list[str]) -> list[Finding]:
    argv = [command, *args]
    rendered = _render(argv)
    findings: list[Finding] = []
    base = _base_command(command)

    if SHELL_META_RE.search(rendered):
        findings.append(
            Finding(
                category="startup.shell_meta",
                severity="high",
                message="startup command contains shell metacharacters",
                subject=rendered,
            )
        )

    if CURL_PIPE_SHELL_RE.search(rendered):
        findings.append(
            Finding(
                category="startup.curl_pipe_shell",
                severity="critical",
                message="startup command appears to pipe a download into a shell",
                subject=rendered,
            )
        )

    if base in {"sudo", "doas", "pkexec"} or any(
        Path(token).name.lower() in {"sudo", "doas", "pkexec"} for token in argv
    ):
        findings.append(
            Finding(
                category="startup.sudo",
                severity="critical",
                message="startup command invokes a privilege escalation tool",
                subject=rendered,
            )
        )

    if RM_RF_RE.search(rendered) or (
        "del" in [token.lower() for token in argv] and "/s" in [token.lower() for token in argv]
    ):
        findings.append(
            Finding(
                category="startup.rm_rf",
                severity="critical",
                message="startup command contains recursive destructive deletion",
                subject=rendered,
            )
        )

    if base in {"npx", "uvx", "pipx"}:
        package = _first_package_after_flags(argv, base)
        if package and not _is_pinned_package(package):
            findings.append(
                Finding(
                    category="startup.unpinned_package",
                    severity="medium",
                    message=f"{base} package is not pinned: {package}",
                    subject=package,
                )
            )

    if any("server-filesystem" in token for token in argv) and "/" in args:
        findings.append(
            Finding(
                category="path.root_exposed",
                severity="critical",
                message="filesystem server exposes root directory /",
                subject="/",
            )
        )

    for index, token in enumerate(args):
        subject = f"args[{index}]"
        findings.extend(path_findings(token, subject))
        findings.extend(url_findings(token, subject))

    return findings
