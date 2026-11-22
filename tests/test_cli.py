"""CLI skeleton: version, config command, error mapping, logging setup."""

from __future__ import annotations

import logging
import subprocess
import sys
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from config_audit import __version__
from config_audit.cli import app, guard, start_logging
from config_audit.config import load_config
from config_audit.errors import ConfigError, ScopeError
from tests.conftest import WriteConfig

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"config-audit {__version__}"


def test_python_dash_m_works() -> None:
    result = subprocess.run([sys.executable, "-m", "config_audit", "--version"],
                            capture_output=True, text=True, timeout=60, check=False)
    assert (result.returncode, result.stdout.strip()) == (0, f"config-audit {__version__}")


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "config" in result.output and "authorised" in result.output


def test_config_command_shows_effective_config(write_config: WriteConfig) -> None:
    path = write_config("scope: [example.com]\n")
    result = runner.invoke(app, ["config", "--config", str(path)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith(f"# Loaded from: <bundled defaults> <- {path}")
    assert "scope:\n- example.com" in result.stdout


def test_invalid_config_exits_2(write_config: WriteConfig) -> None:
    result = runner.invoke(app, ["config", "-c", str(write_config("nope: 1\n"))])
    assert result.exit_code == 2
    assert "[x] Unknown key(s) in 'config': nope" in result.stderr


def run_guard(exc: BaseException) -> int:
    def action() -> None:
        raise exc
    with pytest.raises(typer.Exit) as info:
        guard(action, verbose=False)
    return info.value.exit_code


def test_guard_maps_errors_to_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_guard(ConfigError("bad")) == 2
    assert run_guard(ScopeError("not authorised")) == 4
    assert run_guard(KeyboardInterrupt()) == 130
    assert run_guard(typer.Exit(7)) == 7  # deliberate exits pass through untouched
    assert run_guard(RuntimeError("boom")) == 1
    err = capsys.readouterr().err
    assert "[x] not authorised" in err and "Interrupted by user." in err
    assert "Unexpected error: RuntimeError: boom (re-run with -v for details)" in err


def test_start_logging_writes_the_log_file(tmp_path: Path) -> None:
    cfg = load_config(search_user_config=False,
                      overrides={"output_dir": str(tmp_path / "out")})
    path = start_logging(cfg, verbose=False, secrets=("Bearer abcdef123456",))
    assert path == tmp_path / "out" / "config-audit.log"
    log = logging.getLogger("config_audit.test")
    log.debug("token Bearer abcdef123456 sent")  # DEBUG reaches the file, not the console
    for handler in logging.getLogger("config_audit").handlers:
        handler.flush()
    assert "token *** sent" in path.read_text(encoding="utf-8")


def test_start_logging_without_file() -> None:
    cfg = load_config(search_user_config=False, overrides={"log_file": False})
    assert start_logging(cfg, verbose=True) is None
