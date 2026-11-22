"""The HTTP audit end to end, against sites simulated with respx."""

from __future__ import annotations

from collections.abc import Iterator

import httpx
import pytest
import respx

from config_audit.config import HttpSettings, load_config
from config_audit.errors import TargetUnreachableError
from config_audit.http.audit import audit_http
from config_audit.http.client import ReadOnlyHttpClient
from config_audit.http.headers import CORS_PROBE_ORIGIN
from config_audit.target import Authorization, parse_url
from tests.test_headers import HARDENED

AUTH = Authorization("example.com", "in scope (example.com)")
TARGET = parse_url("example.com")
REFUSED = httpx.ConnectError("Connection refused")


@pytest.fixture()
def settings() -> HttpSettings:
    return load_config(search_user_config=False).http


@pytest.fixture()
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_mocked=True) as router:  # an unexpected request fails
        yield router


def run(settings: HttpSettings) -> tuple[list[str], list[str], int]:
    with ReadOnlyHttpClient(AUTH, settings) as client:
        result = audit_http(TARGET, client)
        return ([f.id for f in result.findings], [n.check for n in result.not_checked],
                client.requests_made)


def test_hardened_site_has_zero_findings(mock: respx.MockRouter,
                                         settings: HttpSettings) -> None:
    mock.get("http://example.com/").respond(301, headers={"Location": "https://example.com/"})
    mock.get("https://example.com/").respond(200, headers=list(HARDENED))
    findings, not_checked, requests = run(settings)
    assert (findings, not_checked) == ([], [])
    assert requests == 4  # https page, http + its redirect hop, CORS probe


def test_cors_probe_sends_the_reserved_origin(mock: respx.MockRouter,
                                              settings: HttpSettings) -> None:
    mock.get("http://example.com/").respond(301, headers={"Location": "https://example.com/"})
    page = mock.get("https://example.com/").respond(
        200, headers=[*HARDENED, ("access-control-allow-origin", CORS_PROBE_ORIGIN),
                      ("access-control-allow-credentials", "true")])
    findings, _, _ = run(settings)
    assert findings == ["HTTP-CORS-REFLECTED-CREDENTIALS"]
    origins = [c.request.headers.get("origin") for c in page.calls]
    assert origins.count(CORS_PROBE_ORIGIN) == 1  # exactly one probe, the rest plain


def test_default_nginx_site(mock: respx.MockRouter, settings: HttpSettings) -> None:
    bare = [("server", "nginx/1.18.0 (Ubuntu)"), ("content-type", "text/html"),
            ("set-cookie", "PHPSESSID=abcdef0123456789; path=/")]
    mock.get("http://example.com/").respond(200, headers=bare)
    mock.get("https://example.com/").respond(200, headers=bare)
    findings, _, _ = run(settings)
    assert findings == [
        "HTTP-NO-REDIRECT-TO-HTTPS", "HTTP-HSTS-MISSING", "HTTP-COOP-MISSING",
        "HTTP-CSP-MISSING", "HTTP-CLICKJACKING", "HTTP-NOSNIFF-MISSING",
        "HTTP-REFERRER-POLICY-MISSING", "HTTP-PERMISSIONS-POLICY-MISSING",
        "HTTP-VERSION-DISCLOSURE", "HTTP-COOKIE-NO-SECURE", "HTTP-COOKIE-NO-HTTPONLY",
        "HTTP-COOKIE-NO-SAMESITE"]


def test_http_only_site(mock: respx.MockRouter, settings: HttpSettings) -> None:
    mock.get("https://example.com/").mock(side_effect=REFUSED)
    mock.get("http://example.com/").respond(200, headers=list(HARDENED))
    with ReadOnlyHttpClient(AUTH, settings) as client:
        result = audit_http(TARGET, client)
    first = result.findings[0]
    assert first.id == "HTTP-NO-HTTPS" and first.target == "http://example.com/"
    assert "https://example.com/: GET https://example.com/ failed: ConnectError" in \
        first.evidence
    ids = [f.id for f in result.findings]
    assert "HTTP-HSTS-MISSING" not in ids and "HTTP-COOKIE-NO-SECURE" not in ids


def test_unreachable_http_is_not_checked_not_assumed(mock: respx.MockRouter,
                                                     settings: HttpSettings) -> None:
    mock.get("http://example.com/").mock(side_effect=REFUSED)
    mock.get("https://example.com/").respond(200, headers=list(HARDENED))
    findings, not_checked, _ = run(settings)
    assert (findings, not_checked) == ([], ["HTTP to HTTPS redirect"])


def test_redirect_to_www_counts_as_https(mock: respx.MockRouter,
                                         settings: HttpSettings) -> None:
    mock.get("http://example.com/").respond(
        301, headers={"Location": "https://www.example.com/"})
    mock.get("https://example.com/").respond(
        301, headers=[("location", "https://www.example.com/"),
                      ("strict-transport-security", "max-age=63072000; includeSubDomains")])
    findings, not_checked, requests = run(settings)
    assert findings == []  # no CSP/framing false positives on a redirect response
    assert not_checked == ["Page security headers"]
    assert requests == 2  # no CORS probe either: there is no page here


def test_nothing_reachable(mock: respx.MockRouter, settings: HttpSettings) -> None:
    mock.route(host="example.com").mock(side_effect=REFUSED)
    with pytest.raises(TargetUnreachableError, match="Nothing to audit") as info, \
            ReadOnlyHttpClient(AUTH, settings) as client:
        audit_http(TARGET, client)
    assert info.value.exit_code == 5


def test_budget_exhaustion_is_reported_as_not_checked(mock: respx.MockRouter,
                                                      settings: HttpSettings) -> None:
    from dataclasses import replace
    mock.get("http://example.com/").respond(301, headers={"Location": "https://example.com/"})
    mock.get("https://example.com/").respond(200, headers=list(HARDENED))
    findings, not_checked, requests = run(replace(settings, max_requests=3))
    assert findings == [] and not_checked == ["CORS origin reflection"]
    assert requests == 3
