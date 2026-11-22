"""Data model: severity order, placeholder filling, report ordering and counts."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from config_audit.models import Area, NotChecked, Report, Severity, fill
from config_audit.rules import default_catalog


def test_severity_rank_and_parse() -> None:
    assert [s.rank for s in Severity] == [4, 3, 2, 1, 0]  # declared worst first
    assert Severity.parse(" High ") is Severity.HIGH
    with pytest.raises(ValueError, match="'severe' is not a severity: use critical, high"):
        Severity.parse("severe")


def test_fill_only_replaces_declared_params() -> None:
    nginx = "server {\n    listen 80;\n}\nchmod 640 {path}  # {other}"
    assert fill(nginx, {"path": "/etc/shadow"}) == \
        "server {\n    listen 80;\n}\nchmod 640 /etc/shadow  # {other}"


def test_finding_fills_title_description_remediation_and_fix() -> None:
    f = default_catalog().finding("LOCAL-SUID-UNUSUAL", "/usr/local/bin/backup",
                                  "  -rwsr-xr-x root  ", path="/usr/local/bin/backup",
                                  bit="SUID", owner="root")
    assert (f.id, f.severity, f.area) == ("LOCAL-SUID-UNUSUAL", Severity.MEDIUM, Area.LOCAL)
    assert f.title == "Unusual SUID/SGID binary /usr/local/bin/backup"
    assert "(SUID, owner root)" in f.description
    assert "dpkg -S /usr/local/bin/backup" in f.remediation
    assert f.fix == {"shell": "chmod u-s,g-s /usr/local/bin/backup"}
    assert f.evidence == "-rwsr-xr-x root"  # trimmed


def test_finding_params_must_match_the_rule() -> None:
    catalog = default_catalog()
    with pytest.raises(ValueError, match=r"takes params \['max_age'\], got \[\]"):
        catalog.finding("HTTP-HSTS-SHORT", "https://example.com")
    with pytest.raises(ValueError, match=r"got \['extra'\]"):
        catalog.finding("HTTP-HSTS-MISSING", "https://example.com", extra="x")
    with pytest.raises(KeyError, match="Unknown rule id 'HTTP-NOPE'"):
        catalog.finding("HTTP-NOPE", "https://example.com")


def test_report_orders_counts_and_worst() -> None:
    c = default_catalog()
    report = Report(targets=["example.com"], areas=[Area.HTTP, Area.TLS],
                    started=datetime(2026, 11, 21, tzinfo=timezone.utc))
    assert report.worst() is None
    report.findings += [
        c.finding("HTTP-NOSNIFF-MISSING", "https://example.com"),
        c.finding("TLS-PROTOCOL-LEGACY", "example.com:443", protocol="TLS 1.0"),
        c.finding("HTTP-CSP-MISSING", "https://example.com"),
        c.finding("TLS-CERT-SELF-SIGNED", "example.com:443"),
        c.finding("HTTP-COOKIE-NO-HTTPONLY", "https://example.com", cookie="b"),
        c.finding("HTTP-COOKIE-NO-HTTPONLY", "https://example.com", cookie="a"),
    ]
    report.not_checked.append(NotChecked(Area.TLS, "SSLv3 support", "example.com:443",
                                         "not supported by the local OpenSSL"))
    order = [(f.id, f.params.get("cookie", "")) for f in report.sorted_findings()]
    assert order == [
        ("TLS-CERT-SELF-SIGNED", ""),  # high
        ("HTTP-CSP-MISSING", ""),  # medium: http before tls
        ("TLS-PROTOCOL-LEGACY", ""),
        ("HTTP-COOKIE-NO-HTTPONLY", "a"), ("HTTP-COOKIE-NO-HTTPONLY", "b"),  # low, by title
        ("HTTP-NOSNIFF-MISSING", ""),
    ]
    assert report.counts() == {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
                               Severity.LOW: 3, Severity.INFO: 0}
    assert report.worst() is Severity.HIGH
