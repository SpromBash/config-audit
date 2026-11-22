"""Allow ``python -m config_audit``."""

from config_audit.cli import app

if __name__ == "__main__":  # pragma: no cover  (runs in a subprocess, see test_cli)
    app(prog_name="config-audit")
