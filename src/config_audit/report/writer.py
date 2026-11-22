"""Write reports to disk (atomically) and apply --fail-on."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from config_audit.errors import ConfigError, FailOnError
from config_audit.models import Report, Severity
from config_audit.report import exports, markdown

FORMATS = ("md", "json", "pentest-report")
_SUFFIX = {"md": ".md", "json": ".json", "pentest-report": ".pentest-report.json"}


def parse_formats(text: str) -> tuple[str, ...]:
    wanted = tuple(dict.fromkeys(f.strip().lower() for f in text.split(",") if f.strip()))
    unknown = [f for f in wanted if f not in FORMATS]
    if unknown:
        raise ConfigError(f"Unknown report format(s) {', '.join(unknown)}: use "
                          f"{', '.join(FORMATS)}")
    return wanted


def base_name(report: Report) -> str:
    """config-audit-<first target>-<YYYYmmdd-HHMMSS>: sortable and filesystem-safe."""
    target = report.targets[0] if report.targets else "audit"
    slug = re.sub(r"[^A-Za-z0-9.-]+", "_", target).strip("_.") or "audit"
    return f"config-audit-{slug[:60]}-{report.started:%Y%m%d-%H%M%S}"


def write_reports(report: Report, output_dir: Path, formats: tuple[str, ...]) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    renderers = {"md": markdown.render, "json": exports.to_json,
                 "pentest-report": exports.to_pentest_report}
    paths = []
    for fmt in formats:
        path = output_dir / (base_name(report) + _SUFFIX[fmt])
        atomic_write(path, renderers[fmt](report))
        paths.append(path)
    return paths


def atomic_write(path: Path, text: str) -> None:
    """Temporary file in the same directory + os.replace: never a half-written report.
    Bytes are written as UTF-8 with LF line endings on every OS."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8"))
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def check_fail_on(report: Report, threshold: Severity | None) -> None:
    """FailOnError (exit 6) if a finding is at or above ``threshold``."""
    if threshold is None:
        return
    hits = [f for f in report.findings if f.severity.rank >= threshold.rank]
    if hits:
        raise FailOnError(f"{len(hits)} finding(s) at or above '{threshold.value}' "
                          "(--fail-on)")
