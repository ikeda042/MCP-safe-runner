from __future__ import annotations

from pathlib import Path

try:
    from platformdirs import user_config_dir as _user_config_dir
    from platformdirs import user_data_dir as _user_data_dir
    from platformdirs import user_state_dir as _user_state_dir
except Exception:  # pragma: no cover - fallback for unusual bootstrap environments
    _user_config_dir = _user_data_dir = _user_state_dir = None  # type: ignore[assignment]


APP_NAME = "mcp-safe-runner"


def _fallback(base: str) -> Path:
    home = Path.home()
    if base == "config":
        return home / ".config" / APP_NAME
    if base == "data":
        return home / ".local" / "share" / APP_NAME
    return home / ".local" / "state" / APP_NAME


def config_dir() -> Path:
    if _user_config_dir is not None:
        return Path(_user_config_dir(APP_NAME, appauthor=False))
    return _fallback("config")


def data_dir() -> Path:
    if _user_data_dir is not None:
        return Path(_user_data_dir(APP_NAME, appauthor=False))
    return _fallback("data")


def state_dir() -> Path:
    if _user_state_dir is not None:
        return Path(_user_state_dir(APP_NAME, appauthor=False))
    return _fallback("state")


def policy_path() -> Path:
    return config_dir() / "policy.yaml"


def launchers_dir() -> Path:
    return data_dir() / "launchers"


def audit_log_path() -> Path:
    return state_dir() / "audit.jsonl"


def fingerprint_store_path() -> Path:
    return state_dir() / "fingerprints.json"


def install_manifest_path() -> Path:
    return state_dir() / "install_manifest.json"
