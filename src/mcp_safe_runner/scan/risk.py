from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from mcp_safe_runner.severity import SEVERITY_ORDER


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str
    message: str
    subject: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
        }
        if self.subject is not None:
            data["subject"] = self.subject
        if self.metadata:
            data["metadata"] = self.metadata
        return data


def highest_severity(findings: list[Finding]) -> str:
    if not findings:
        return "low"
    return max((finding.severity for finding in findings), key=lambda item: SEVERITY_ORDER[item])
