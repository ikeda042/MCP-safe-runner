from __future__ import annotations

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def normalize_severity(value: str) -> str:
    lowered = value.lower()
    if lowered not in SEVERITY_ORDER:
        raise ValueError(f"unknown severity: {value}")
    return lowered


def severity_gte(value: str, threshold: str) -> bool:
    return (
        SEVERITY_ORDER[normalize_severity(value)] >= SEVERITY_ORDER[normalize_severity(threshold)]
    )


def max_severity(values: list[str]) -> str:
    if not values:
        return "info"
    return max(values, key=lambda item: SEVERITY_ORDER[normalize_severity(item)])
