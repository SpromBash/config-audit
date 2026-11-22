"""Header checks on hand-written responses: what is reported, and what is not."""

from __future__ import annotations

import pytest

from config_audit.http import headers as h
from config_audit.http.client import HttpResponse
from config_audit.http.cookies import parse_set_cookie
from config_audit.models import Finding
from config_audit.rules import default_catalog

C = default_catalog()
URL = "https://example.com/"
STRICT_CSP = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
HARDENED = (
    ("strict-transport-security", "max-age=63072000; includeSubDomains; preload"),
    ("content-security-policy", STRICT_CSP),
    ("x-frame-options", "DENY"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
    ("permissions-policy", "camera=(), microphone=()"),
    ("cross-origin-opener-policy", "same-origin"),
    ("server", "nginx"),
    ("set-cookie", "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"),
    ("content-type", "text/html; charset=utf-8"),
)


def resp(*headers: tuple[str, str], body: bytes = b"", status: int = 200) -> HttpResponse:
    return HttpResponse(URL, status, tuple(headers), body)


def ids(findings: list[Finding]) -> list[str]:
    return [f.id for f in findings]


def test_hardened_page_has_no_findings() -> None:
    assert h.analyze_page(resp(*HARDENED), C, https=True) == []


def test_bare_page_reports_every_missing_header() -> None:
    found = h.analyze_page(resp(("server", "Apache/2.4.41 (Ubuntu)")), C, https=True)
    assert ids(found) == [
        "HTTP-HSTS-MISSING", "HTTP-COOP-MISSING", "HTTP-CSP-MISSING", "HTTP-CLICKJACKING",
        "HTTP-NOSNIFF-MISSING", "HTTP-REFERRER-POLICY-MISSING",
        "HTTP-PERMISSIONS-POLICY-MISSING", "HTTP-VERSION-DISCLOSURE"]
    assert found[0].evidence == \
        "No Strict-Transport-Security header in the response (HTTP 200 from https://example.com/)"
    assert found[-1].title == "Software version disclosed in Server header"


def test_plain_http_skips_https_only_checks() -> None:
    found = ids(h.analyze_page(resp(*HARDENED[1:]), C, https=False))
    assert "HTTP-HSTS-MISSING" not in found and "HTTP-COOP-MISSING" not in found
    assert "HTTP-COOKIE-NO-SECURE" not in found  # Secure is meaningless without HTTPS


@pytest.mark.parametrize(("values", "expected"), [
    (["max-age=31536000; includeSubDomains"], []),
    (['max-age="31536000"; includesubdomains'], []),  # quoted value is valid (RFC 6797)
    (["max-age=300; includeSubDomains"], ["HTTP-HSTS-SHORT"]),
    (["max-age=0"], ["HTTP-HSTS-SHORT", "HTTP-HSTS-NO-SUBDOMAINS"]),
    (["max-age=31536000"], ["HTTP-HSTS-NO-SUBDOMAINS"]),
    (["includeSubDomains"], ["HTTP-HSTS-INVALID"]),
    (["max-age=abc; includeSubDomains"], ["HTTP-HSTS-INVALID"]),
    (["max-age=1; max-age=31536000"], ["HTTP-HSTS-INVALID"]),
    (["max-age=31536000; includeSubDomains", "max-age=0"], ["HTTP-HSTS-INVALID"]),
])
def test_hsts(values: list[str], expected: list[str]) -> None:
    found = h.check_hsts(resp(*(("strict-transport-security", v) for v in values)), C)
    assert ids(found) == expected


def test_hsts_messages() -> None:
    [short] = h.check_hsts(resp(("strict-transport-security", "max-age=300; includeSubDomains")),
                           C)
    assert short.title == "HSTS max-age is too short (300 seconds)"
    [dup] = h.check_hsts(resp(("strict-transport-security", "max-age=31536000; "
                                                            "includeSubDomains"),
                              ("strict-transport-security", "max-age=0")), C)
    assert "sent 2 times; browsers only use the first" in dup.description


def test_csp_from_meta_and_report_only() -> None:
    meta = b"<html><head><meta http-equiv='Content-Security-Policy' content=\"" + \
        STRICT_CSP.encode() + b"\"></head>"
    page = resp(("content-type", "text/html"), body=meta)
    assert h.check_csp(page, C) == []  # a <meta> policy counts for CSP...
    assert ids(h.check_clickjacking(page, C)) == ["HTTP-CLICKJACKING"]  # ...not for framing
    only_report = resp(("content-security-policy-report-only", STRICT_CSP))
    [f] = h.check_csp(only_report, C)
    assert f.id == "HTTP-CSP-REPORT-ONLY" and "Report-Only: default-src" in f.evidence
    weak = h.check_csp(resp(("content-security-policy",
                             "default-src 'self' 'unsafe-inline'; object-src 'none'; "
                             "base-uri 'self'")), C)
    assert ids(weak) == ["HTTP-CSP-UNSAFE-INLINE"]
    assert weak[0].title == "CSP allows inline scripts ('unsafe-inline' in default-src)"


@pytest.mark.parametrize(("hdrs", "protected"), [
    ((("x-frame-options", "sameorigin"),), True),
    ((("content-security-policy", "frame-ancestors 'none'"),), True),
    ((("x-frame-options", "ALLOW-FROM https://example.com"),), False),  # obsolete
    ((("x-frame-options", "DENY, DENY"),), False),  # invalid value: browsers ignore it
    ((), False),
])
def test_clickjacking(hdrs: tuple[tuple[str, str], ...], protected: bool) -> None:
    assert (h.check_clickjacking(resp(*hdrs), C) == []) is protected


def test_nosniff_and_referrer() -> None:
    assert h.check_nosniff(resp(("x-content-type-options", "NoSniff")), C) == []
    [bad] = h.check_nosniff(resp(("x-content-type-options", "yes")), C)
    assert bad.evidence == "X-Content-Type-Options: yes"
    assert h.check_referrer_policy(resp(("referrer-policy", "no-referrer")), C) == []
    # comma list: the last token the browser understands wins
    assert h.check_referrer_policy(resp(("referrer-policy", "unsafe-url, same-origin")),
                                   C) == []
    [unsafe] = h.check_referrer_policy(
        resp(("referrer-policy", "same-origin, no-referrer-when-downgrade, bogus")), C)
    assert unsafe.title == "Referrer-Policy leaks full URLs (no-referrer-when-downgrade)"
    assert h.check_permissions_policy(resp(("feature-policy", "camera 'none'")), C) == []


@pytest.mark.parametrize(("hdrs", "expected"), [
    ((("server", "nginx"),), []),
    ((("server", "Microsoft-IIS/10.0"), ("x-powered-by", "ASP.NET"),
      ("x-aspnet-version", "4.0.30319")), ["Server", "X-AspNet-Version"]),
    ((("x-powered-by", "PHP/8.1.2"), ("x-powered-by", "PHP/8.1.2")), ["X-Powered-By"]),
])
def test_version_disclosure(hdrs: tuple[tuple[str, str], ...], expected: list[str]) -> None:
    found = h.check_version_disclosure(resp(*hdrs), C)
    assert [f.params["header"] for f in found] == expected


def test_cookies() -> None:
    page = resp(
        ("set-cookie", "PHPSESSID=s3cr3tvalue; path=/"),
        ("set-cookie", "theme=dark; Secure; SameSite=Lax"),  # not session-like: no HttpOnly
        ("set-cookie", "old_session=; Max-Age=0"),  # a deletion: ignored
        ("set-cookie", "PHPSESSID=again; Secure"),  # same name again: reported once
        ("set-cookie", "garbage-without-equals"),
    )
    found = h.check_cookies(page, C, https=True)
    assert [(f.id, f.params["cookie"]) for f in found] == [
        ("HTTP-COOKIE-NO-SECURE", "PHPSESSID"), ("HTTP-COOKIE-NO-HTTPONLY", "PHPSESSID"),
        ("HTTP-COOKIE-NO-SAMESITE", "PHPSESSID")]
    assert found[0].evidence == "Set-Cookie: PHPSESSID=***; path=/"  # value never reported
    assert all("s3cr3t" not in f.evidence for f in found)


def test_cookie_parsing_details() -> None:
    cookie = parse_set_cookie("Auth_Token=abc; Max-Age=3600; SameSite=None; samesite=Lax")
    assert cookie is not None
    assert cookie.samesite == "none" and not cookie.is_deletion and cookie.looks_like_session
    assert cookie.masked() == "Auth_Token=***; Max-Age=3600; SameSite=None; samesite=Lax"
    assert parse_set_cookie("=nameless") is None
    deleted = parse_set_cookie("a=b; Max-Age=-1")
    assert deleted is not None and deleted.is_deletion
    assert parse_set_cookie("a=b; Max-Age=soon") is not None


@pytest.mark.parametrize(("hdrs", "expected"), [
    ((("access-control-allow-origin", h.CORS_PROBE_ORIGIN),
      ("access-control-allow-credentials", "true")), ["HTTP-CORS-REFLECTED-CREDENTIALS"]),
    ((("access-control-allow-origin", h.CORS_PROBE_ORIGIN),), ["HTTP-CORS-REFLECTED"]),
    ((("access-control-allow-origin", "*"),), ["HTTP-CORS-WILDCARD"]),
    ((("access-control-allow-origin", "https://app.example.com"),), []),
    ((), []),
])
def test_cors(hdrs: tuple[tuple[str, str], ...], expected: list[str]) -> None:
    found = h.check_cors(resp(*hdrs), C)
    assert ids(found) == expected
    if found:
        assert found[0].evidence.startswith(f"Request Origin: {h.CORS_PROBE_ORIGIN}\n")
