"""Load and validate the YAML configuration.

Layers: bundled ``data/default_config.yaml`` <- user file (``--config`` or
``$XDG_CONFIG_HOME/config-audit/config.yaml``) <- command-line overrides.
Mappings are merged recursively, lists are replaced. The result is a tree of
frozen dataclasses: after loading, nothing can modify the configuration by
accident.

Validation is strict: unknown keys are rejected (a typo such as ``log_levle``
would otherwise be silently ignored) and every error names the exact key.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from config_audit import __version__
from config_audit.errors import ConfigError, InvalidTargetError
from config_audit.target import normalize_scope_entry

APP_DIR_NAME = "config-audit"
CONFIG_FILE_NAME = "config.yaml"
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
TLS_ENGINES = ("auto", "native", "nmap")
_TOP_KEYS = ("output_dir", "log_level", "log_file", "scope", "http", "tls", "local")


@dataclass(frozen=True)
class HttpSettings:
    timeout: float
    max_requests: int
    max_body_kb: int
    user_agent: str


@dataclass(frozen=True)
class TlsSettings:
    timeout: float
    max_handshakes: int
    expiry_warning_days: int
    ca_file: Path | None
    engine: str  # auto | native | nmap
    nmap_path: str | None
    nmap_timeout: float


@dataclass(frozen=True)
class LocalSettings:
    root: Path
    scan_dirs: tuple[str, ...]
    max_walk_entries: int


@dataclass(frozen=True)
class Config:
    output_dir: Path
    log_level: str
    log_file: bool
    scope: tuple[str, ...]
    http: HttpSettings
    tls: TlsSettings
    local: LocalSettings
    origins: tuple[str, ...]  # where each layer came from, for 'config-audit config'


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def user_config_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / APP_DIR_NAME / CONFIG_FILE_NAME


def load_config(
    path: Path | None = None, *, search_user_config: bool = True,
    overrides: dict[str, Any] | None = None,
) -> Config:
    """Bundled defaults <- user file <- ``overrides`` (command-line options).

    Overrides go through exactly the same validation as the YAML, so a bad
    command-line value fails with the same message as the same value in a file.
    """
    raw = parse_yaml(bundled_text("default_config.yaml"), "<bundled defaults>")
    origins = ["<bundled defaults>"]

    user_file: Path | None = None
    if path is not None:
        user_file = path.expanduser()
        if not user_file.is_file():
            raise ConfigError(f"Config file not found: {user_file}")
    elif search_user_config and user_config_path().is_file():
        user_file = user_config_path()

    if user_file is not None:
        raw = deep_merge(raw, parse_yaml(user_file.read_text(encoding="utf-8"), str(user_file)))
        origins.append(str(user_file))

    if overrides:
        raw = deep_merge(raw, overrides)
        origins.append("command line")

    return _build(raw, tuple(origins))


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Merge ``override`` into ``base``: mappings recursively, anything else replaced."""
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def bundled_text(name: str) -> str:
    """Text of a file shipped in ``config_audit/data`` (works from a wheel too)."""
    # One joinpath() per component: several arguments need Python 3.11.
    data = resources.files("config_audit").joinpath("data")
    return data.joinpath(name).read_text(encoding="utf-8")


def parse_yaml(text: str, origin: str) -> dict[str, Any]:
    try:
        data = yaml.safe_load(text)  # safe_load: never builds arbitrary Python objects
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {origin}: {exc}") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{origin}: top level must be a mapping")
    return data


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #
def _build(raw: dict[str, Any], origins: tuple[str, ...]) -> Config:
    check_keys(raw, _TOP_KEYS, "")
    log_level = get_str(raw, "log_level", "").upper()
    if log_level not in LOG_LEVELS:
        raise ConfigError(f"'log_level' must be one of {', '.join(LOG_LEVELS)}")
    scope = tuple(dict.fromkeys(
        _scope_entry(e) for e in get_str_list(raw, "scope", "") if e.strip()))

    h = get_section(raw, "http", "")
    check_keys(h, ("timeout", "max_requests", "max_body_kb", "user_agent"), "http")
    http = HttpSettings(
        timeout=get_number(h, "timeout", "http", minimum=1, maximum=120),
        max_requests=get_int(h, "max_requests", "http", minimum=1, maximum=200),
        max_body_kb=get_int(h, "max_body_kb", "http", minimum=16, maximum=10240),
        user_agent=get_str(h, "user_agent", "http").replace("{version}", __version__),
    )
    t = get_section(raw, "tls", "")
    check_keys(t, ("timeout", "max_handshakes", "expiry_warning_days", "ca_file", "engine",
                   "nmap_path", "nmap_timeout"), "tls")
    ca_file = None
    if t.get("ca_file") is not None:
        ca_file = Path(get_str(t, "ca_file", "tls")).expanduser()
        if not ca_file.is_file():
            raise ConfigError(f"'tls.ca_file': {ca_file} does not exist")
    tls = TlsSettings(
        timeout=get_number(t, "timeout", "tls", minimum=1, maximum=120),
        max_handshakes=get_int(t, "max_handshakes", "tls", minimum=1, maximum=100),
        expiry_warning_days=get_int(t, "expiry_warning_days", "tls", minimum=0, maximum=365),
        ca_file=ca_file,
        engine=get_choice(t, "engine", "tls", TLS_ENGINES),
        nmap_path=get_str(t, "nmap_path", "tls") if t.get("nmap_path") is not None else None,
        nmap_timeout=get_number(t, "nmap_timeout", "tls", minimum=10, maximum=3600),
    )
    lo = get_section(raw, "local", "")
    check_keys(lo, ("root", "scan_dirs", "max_walk_entries"), "local")
    scan_dirs = tuple(dict.fromkeys(d.rstrip("/") or "/" for d in
                                    get_str_list(lo, "scan_dirs", "local")))
    if not all(d.startswith("/") for d in scan_dirs):
        raise ConfigError("'local.scan_dirs' must be absolute paths (/etc, /usr...)")
    local = LocalSettings(
        root=Path(get_str(lo, "root", "local")).expanduser(),
        scan_dirs=scan_dirs,
        max_walk_entries=get_int(lo, "max_walk_entries", "local", minimum=1000),
    )
    return Config(
        output_dir=Path(get_str(raw, "output_dir", "")).expanduser(),
        log_level=log_level,
        log_file=get_bool(raw, "log_file", ""),
        scope=scope,
        http=http,
        tls=tls,
        local=local,
        origins=origins,
    )


def _scope_entry(value: str) -> str:
    try:
        return normalize_scope_entry(value)
    except InvalidTargetError as exc:
        raise ConfigError(f"'scope': {exc}") from None


# Generic helpers (reused by every config section) ----------------------------
def key_name(where: str, key: str) -> str:
    return f"{where}.{key}" if where else key


def check_keys(mapping: dict[str, Any], allowed: tuple[str, ...], where: str) -> None:
    unknown = sorted(set(map(str, mapping)) - set(allowed))
    if unknown:
        raise ConfigError(
            f"Unknown key(s) in '{where or 'config'}': {', '.join(unknown)}. "
            f"Allowed: {', '.join(allowed)}"
        )


def get_value(mapping: dict[str, Any], key: str, where: str) -> Any:
    if key not in mapping:
        raise ConfigError(f"Missing required key '{key_name(where, key)}'")
    return mapping[key]


def get_section(mapping: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    value = get_value(mapping, key, where)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"'{key_name(where, key)}' must be a mapping")
    return value


def get_str(mapping: dict[str, Any], key: str, where: str) -> str:
    value = get_value(mapping, key, where)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"'{key_name(where, key)}' must be a non-empty string")
    return value.strip()


def get_str_list(mapping: dict[str, Any], key: str, where: str) -> list[str]:
    value = get_value(mapping, key, where)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"'{key_name(where, key)}' must be a list of strings")
    return value


def get_bool(mapping: dict[str, Any], key: str, where: str) -> bool:
    value = get_value(mapping, key, where)
    if not isinstance(value, bool):
        raise ConfigError(f"'{key_name(where, key)}' must be true or false")
    return value


def get_number(mapping: dict[str, Any], key: str, where: str, *, minimum: float,
               maximum: float | None = None) -> float:
    value = get_value(mapping, key, where)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < minimum \
            or (maximum is not None and value > maximum):
        bounds = f">= {minimum}" + (f" and <= {maximum}" if maximum is not None else "")
        raise ConfigError(f"'{key_name(where, key)}' must be a number {bounds}")
    return float(value)


def get_int(mapping: dict[str, Any], key: str, where: str, *, minimum: int,
            maximum: int | None = None) -> int:
    value = get_value(mapping, key, where)
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum \
            or (maximum is not None and value > maximum):
        bounds = f">= {minimum}" + (f" and <= {maximum}" if maximum is not None else "")
        raise ConfigError(f"'{key_name(where, key)}' must be an integer {bounds}")
    return value


def get_choice(mapping: dict[str, Any], key: str, where: str, choices: tuple[str, ...]) -> str:
    value = get_str(mapping, key, where).lower()
    if value not in choices:
        raise ConfigError(f"'{key_name(where, key)}' must be one of {', '.join(choices)}")
    return value
