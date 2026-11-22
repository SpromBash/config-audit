"""Reports: Markdown (with hostile values), JSON, pentest-report export, console, files."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from config_audit.errors import ConfigError, FailOnError
from config_audit.models import Area, NotChecked, Report, Severity
from config_audit.report import console, exports, markdown
from config_audit.report.text import fenced, md_inline
from config_audit.report.writer import base_name, check_fail_on, parse_formats, write_reports
from config_audit.rules import default_catalog

C = default_catalog()
STARTED = datetime(2026, 11, 22, 10, 30, 0, tzinfo=timezone.utc)
HOSTILE_COOKIE = "a|b<script>"


def sample() -> Report:
    report = Report(targets=["https://example.com/", "example.com:443"],
                    areas=[Area.HTTP, Area.TLS, Area.LOCAL], started=STARTED,
                    finished=STARTED + timedelta(seconds=12.5),
                    notes=["example.com: in scope (example.com)"])
    report.findings += [
        C.finding("HTTP-COOKIE-NO-SECURE", "https://example.com/",
                  f"Set-Cookie: {HOSTILE_COOKIE}=***", cookie=HOSTILE_COOKIE),
        C.finding("TLS-CERT-EXPIRING", "example.com:443", "Subject: example.com\n```oops```",
                  days="12", date="2026-12-04"),
        C.finding("LOCAL-SHADOW-READABLE", "/etc/shadow", "-rw-r--r-- root:shadow /etc/shadow",
                  path="/etc/shadow", mode="0644"),
        C.finding("HTTP-REFERRER-POLICY-MISSING", "https://example.com/"),
    ]
    report.not_checked.append(NotChecked(Area.TLS, "RC4 cipher suites", "example.com:443",
                                         "the local OpenSSL has no RC4 | use nmap"))
    return report


def test_text_helpers() -> None:
    assert md_inline("a|b <x> *y* `z`\nnext") == r"a\|b &lt;x&gt; \*y\* \`z\` next"
    assert fenced("plain") == "```\nplain\n```"
    assert fenced("has ``` and ````").startswith("`````\n")  # longer than any run inside
    assert fenced("x", "nginx").startswith("```nginx\n")


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #
def test_markdown_structure() -> None:
    md = markdown.render(sample())
    assert md.startswith("# config-audit report\n")
    assert "| Duration | 12.5 s |" in md
    assert "- example.com: in scope (example.com)" in md
    assert "| critical | 1 |" in md and "| medium | 2 |" in md and "| info | 1 |" in md
    assert "**4 finding(s)**, worst severity **critical**." in md
    # findings, most severe first, with a ready-to-paste fix
    assert md.index("[CRITICAL] Password hash file /etc/shadow") < md.index("[MEDIUM]")
    assert "```bash\nchown root:shadow /etc/shadow\nchmod 640 /etc/shadow\n```" in md
    assert "**Rule:** `LOCAL-SHADOW-READABLE` · **Target:** /etc/shadow · **CWE-732**" in md
    assert "## Not checked" in md and "are **not** passed" in md
    assert md.endswith("it never modifies the audited system.*\n")


def test_markdown_neutralises_hostile_values() -> None:
    md = markdown.render(sample())
    # Outside code blocks it is escaped (title, table)...
    assert r"Cookie a\|b&lt;script&gt; without the Secure flag" in md
    # ...and the only raw occurrence is inside the evidence fence, where Markdown
    # renders it as literal text (the evidence must show the value as received).
    assert md.count("<script>") == 1
    assert "```\nSet-Cookie: a|b<script>=***\n```" in md
    assert "````\nSubject: example.com\n```oops```\n````" in md  # fence outgrows content
    assert r"no RC4 \| use nmap" in md  # a pipe cannot break the table


def test_markdown_for_a_clean_audit() -> None:
    clean = Report(targets=["example.com"], areas=[Area.HTTP], started=STARTED)
    md = markdown.render(clean)
    assert "**0 finding(s)**: nothing to fix." in md
    assert "## Findings" not in md and "## Not checked" not in md
    assert "| Duration | 0.0 s |" in md  # no finish time: duration 0, no crash


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #
def test_json_report() -> None:
    data = json.loads(exports.to_json(sample()))
    assert data["schema"] == "config-audit/report@1"
    assert data["tool"]["name"] == "config-audit"
    assert data["summary"] == {"total": 4, "worst": "critical", "by_severity": {
        "critical": 1, "high": 0, "medium": 2, "low": 0, "info": 1}}
    first = data["findings"][0]
    assert first["id"] == "LOCAL-SHADOW-READABLE" and first["cwe"] == "CWE-732"
    assert first["fix"]["shell"].startswith("chown root:shadow /etc/shadow")
    assert data["findings"][-1]["cwe"] is None  # Referrer-Policy rule has no CWE
    assert data["not_checked"][0]["check"] == "RC4 cipher suites"
    assert data["started"] == "2026-11-22T10:30:00+00:00"


# --------------------------------------------------------------------------- #
# pentest-report export
# --------------------------------------------------------------------------- #
def test_pentest_report_export_follows_the_contract() -> None:
    data = json.loads(exports.to_pentest_report(sample()))
    assert data["schema"] == "pentest-report/findings@1"
    for item in data["findings"]:
        assert set(item) <= exports.PENTEST_REPORT_FIELDS  # unknown keys are errors there
        assert item["source"] == "config-audit" and item["severity"] in \
            ("critical", "high", "medium", "low", "info")
    shadow = data["findings"][0]
    assert shadow["affected"] == ["/etc/shadow"] and shadow["cwe"] == "CWE-732"
    assert shadow["category"] == "Security misconfiguration (local system)"
    assert shadow["poc"] == "```\n-rw-r--r-- root:shadow /etc/shadow\n```"
    assert "shell:\n\n```bash\nchown root:shadow /etc/shadow" in shadow["remediation"]
    referrer = data["findings"][-1]
    assert "cwe" not in referrer and "poc" not in referrer  # optional fields left out
    cookie = data["findings"][1]
    # found by importing into the real pentest-report: its sections are rendered as
    # Markdown, so the producer must escape target-controlled text
    assert "<script>" not in cookie["description"]
    assert r"the cookie a\|b&lt;script&gt; over plain HTTP" in cookie["description"]
    assert cookie["poc"] == f"```\nSet-Cookie: {HOSTILE_COOKIE}=***\n```"  # inert in a fence


def test_source_id_is_stable_across_audits() -> None:
    a = C.finding("TLS-CERT-EXPIRING", "example.com:443", days="12", date="2026-12-04")
    b = C.finding("TLS-CERT-EXPIRING", "example.com:443", days="5", date="2026-12-04")
    assert exports.source_id(a) == exports.source_id(b) == \
        "TLS-CERT-EXPIRING|example.com:443"  # days left drift: same weakness
    c1 = C.finding("HTTP-COOKIE-NO-SECURE", "https://example.com/", cookie="sid")
    c2 = C.finding("HTTP-COOKIE-NO-SECURE", "https://example.com/", cookie="theme")
    assert exports.source_id(c1) != exports.source_id(c2)  # different cookies differ
    assert exports.source_id(c1) == "HTTP-COOKIE-NO-SECURE|https://example.com/|cookie=sid"


# --------------------------------------------------------------------------- #
# Console
# --------------------------------------------------------------------------- #
def test_console_summary() -> None:
    text = console.render(sample())
    lines = text.splitlines()
    assert lines[0].split()[:3] == ["SEVERITY", "RULE", "TARGET"]
    assert lines[1].startswith("critical  LOCAL-SHADOW-READABLE")
    assert "4 finding(s): 1 critical, 2 medium, 1 info" in text
    assert "Not checked (1):" in text and "[tls] RC4 cipher suites" in text
    long_target = Report(targets=["x"], areas=[Area.HTTP], started=STARTED)
    long_target.findings.append(C.finding("HTTP-CSP-MISSING", "https://" + "a" * 60 + "/"))
    rendered = console.render(long_target)
    assert "..." in rendered and rendered.isascii()  # safe in any console code page
    empty = Report(targets=["x"], areas=[Area.HTTP], started=STARTED)
    assert console.render(empty) == "0 finding(s): nothing to fix"


# --------------------------------------------------------------------------- #
# Files and --fail-on
# --------------------------------------------------------------------------- #
def test_parse_formats() -> None:
    assert parse_formats("md, JSON,md") == ("md", "json")
    assert parse_formats("pentest-report") == ("pentest-report",)
    with pytest.raises(ConfigError, match="Unknown report format.*html"):
        parse_formats("md,html")


def test_base_name_is_safe_and_sortable() -> None:
    report = sample()
    assert base_name(report) == "config-audit-https_example.com-20261122-103000"
    report.targets = ["[2001:db8::1]:8443"]
    assert base_name(report) == "config-audit-2001_db8_1_8443-20261122-103000"
    report.targets = []
    assert base_name(report).startswith("config-audit-audit-")


def test_write_reports(tmp_path: Path) -> None:
    out = tmp_path / "reports"
    paths = write_reports(sample(), out, ("md", "json", "pentest-report"))
    assert [p.name.split("103000")[1] for p in paths] == [".md", ".json",
                                                           ".pentest-report.json"]
    raw = paths[0].read_bytes()
    assert b"\r\n" not in raw and "·".encode() in raw  # UTF-8, LF on every OS
    json.loads(paths[1].read_text(encoding="utf-8"))
    assert sorted(p.name for p in out.iterdir()) == sorted(p.name for p in paths)  # no .tmp


def test_fail_on() -> None:
    report = sample()  # worst: critical; also medium and info
    check_fail_on(report, None)
    with pytest.raises(FailOnError, match="1 finding\\(s\\) at or above 'critical'") as info:
        check_fail_on(report, Severity.CRITICAL)
    assert info.value.exit_code == 6
    with pytest.raises(FailOnError, match="3 finding"):
        check_fail_on(report, Severity.MEDIUM)
    report.findings = [f for f in report.findings if f.severity is Severity.INFO]
    check_fail_on(report, Severity.LOW)  # only info left: passes


def test_failed_write_leaves_no_partial_file(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    def broken_replace(src: str, dst: str) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk full"):
        write_reports(sample(), tmp_path, ("md",))
    assert list(tmp_path.iterdir()) == []  # neither the report nor its temporary file
