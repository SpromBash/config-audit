"""Shared fixtures. Every test is hermetic: no real user config, no network, no tools."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from config_audit.log import reset_logging

FIXTURES = Path(__file__).parent / "fixtures"

WriteConfig = Callable[[str], Path]


@pytest.fixture(autouse=True)
def _isolate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    # A real ~/.config/config-audit/config.yaml must never leak into tests.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    yield
    reset_logging()  # closes file handlers, so tmp_path can be deleted on Windows


@pytest.fixture()
def write_config(tmp_path: Path) -> WriteConfig:
    """Write a YAML text to a temporary config file and return its path."""

    def factory(text: str) -> Path:
        path = tmp_path / "config.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    return factory
