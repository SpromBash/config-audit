"""Header checks: pure functions from an :class:`HttpResponse` to findings.

No I/O here: :mod:`config_audit.http.audit` does the requests, these functions
only read responses, so each criterion is tested with a hand-written response.
"""

from __future__ import annotations

import re

from config_audit.http import csp
from config_audit.http.client import HttpResponse
from config_audit.http.cookies import parse_set_cookie
from config_audit.models import Finding
from config_audit.rules import Catalog

HSTS_MIN_MAX_AGE = 15_552_000  # 180 days: the usual minimum (Mozilla Observatory, OWASP)
CORS_PROBE_ORIGIN = "https://config-audit-origin-check.example"  # reserved TLD: never real
VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                   "x-generator", "x-drupal-cache-version")
REFERRER_TOKENS = ("no-referrer", "no-referrer-when-downgrade", "origin",
                   "origin-when-cross-origin", "same-origin", "strict-origin",
                   "strict-origin-when-cross-origin", "unsafe-url")
UNSAFE_REFERRER = ("unsafe-url", "no-referrer-when-downgrade")
_VERSION_RE = re.compile(r"\d+\.\d+")
_PRETTY = {"x-powered-by": "X-Powered-By", "x-aspnet-version": "X-AspNet-Version",
           "x-aspnetmvc-version": "X-AspNetMvc-Version", "x-generator": "X-Generator",
           "x-drupal-cache-version": "X-Drupal-Cache-Version", "server": "Server"}


def absent(name: str, resp: HttpResponse) -> str:
    return f"No {name} header in the response (HTTP {resp.status} from {resp.url})"


# --------------------------------------------------------------------------- #
# HSTS (only meaningful over HTTPS: browsers ignore it on plain HTTP)
# --------------------------------------------------------------------------- #
def check_hsts(resp: HttpResponse, catalog: Catalog) -> list[Finding]:
    values = resp.header_all("strict-transport-security")
    if not values:
        return [catalog.finding("HTTP-HSTS-MISSING", resp.url,
                                absent("Strict-Transport-Security", resp))]
    found: list[Finding] = []
    evidence = "\n".join(f"Strict-Transport-Security: {v}" for v in values)
    if len(values) > 1:
        found.append(catalog.finding(
            "HTTP-HSTS-INVALID", resp.url, evidence,
            problem=f"sent {len(values)} times; browsers only use the first"))
    directives: dict[str, str] = {}
    for part in values[0].split(";"):
        key, _, value = part.strip().partition("=")
        key = key.strip().lower()
        if not key:
            continue
        if key in directives:
            return [*found, catalog.finding("HTTP-HSTS-INVALID", resp.url, evidence,
                                            problem=f"directive '{key}' repeated")]
        directives[key] = value.strip().strip('"')
    max_age = directives.get("max-age")
    if max_age is None or not max_age.isdigit():
        return [*found, catalog.finding("HTTP-HSTS-INVALID", resp.url, evidence,
                                        problem="no valid numeric max-age")]
    if int(max_age) < HSTS_MIN_MAX_AGE:
        found.append(catalog.finding("HTTP-HSTS-SHORT", resp.url, evidence, max_age=max_age))
    if "includesubdomains" not in directives:
        found.append(catalog.finding("HTTP-HSTS-NO-SUBDOMAINS", resp.url, evidence))
    return found


# --------------------------------------------------------------------------- #
# CSP and clickjacking
# --------------------------------------------------------------------------- #
def enforced_policies(resp: HttpResponse) -> tuple[list[csp.Policy], list[csp.Policy]]:
    """(header policies, <meta> policies) that the browser enforces."""
    headers = csp.parse_all(resp.header_all("content-security-policy"))
    metas: list[csp.Policy] = []
    if "html" in (resp.header("content-type") or "") and resp.body:
        metas = [csp.parse(p) for p in
                 csp.meta_policies(resp.body.decode("utf-8", errors="replace"))]
    return headers, metas


def check_csp(resp: HttpResponse, catalog: Catalog) -> list[Finding]:
    headers, metas = enforced_policies(resp)
    policies = headers + metas
    if not policies:
        report_only = resp.header_all("content-security-policy-report-only")
        if report_only:
            evidence = "\n".join(f"Content-Security-Policy-Report-Only: {v}"
                                 for v in report_only)
            return [catalog.finding("HTTP-CSP-REPORT-ONLY", resp.url, evidence)]
        return [catalog.finding("HTTP-CSP-MISSING", resp.url,
                                absent("Content-Security-Policy", resp))]
    evidence = "\n".join([f"Content-Security-Policy: {p.raw}" for p in headers]
                         + [f'<meta http-equiv="Content-Security-Policy" content="{p.raw}">'
                            for p in metas])
    return [catalog.finding(w.rule_id, resp.url, evidence, **w.kwargs())
            for w in csp.analyze(policies)]


def check_clickjacking(resp: HttpResponse, catalog: Catalog) -> list[Finding]:
    # frame-ancestors only works as a header (ignored in <meta>); X-Frame-Options
    # protects only with DENY or SAMEORIGIN (ALLOW-FROM is obsolete and ignored).
    headers = csp.parse_all(resp.header_all("content-security-policy"))
    xfo = (resp.header("x-frame-options") or "").strip().upper()
    if csp.frame_ancestors_protects(headers) or xfo in ("DENY", "SAMEORIGIN"):
        return []
    evidence = f"X-Frame-Options: {xfo}" if xfo else absent("X-Frame-Options", resp)
    return [catalog.finding("HTTP-CLICKJACKING", resp.url,
                            evidence + "; no CSP frame-ancestors")]


# --------------------------------------------------------------------------- #
# Simple headers
# --------------------------------------------------------------------------- #
def check_nosniff(resp: HttpResponse, catalog: Catalog) -> list[Finding]:
    value = resp.header("x-content-type-options")
    if value is not None and value.strip().lower() == "nosniff":
        return []
    evidence = f"X-Content-Type-Options: {value}" if value is not None else \
        absent("X-Content-Type-Options", resp)
    return [catalog.finding("HTTP-NOSNIFF-MISSING", resp.url, evidence)]


def check_referrer_policy(resp: HttpResponse, catalog: Catalog) -> list[Finding]:
    value = resp.header("referrer-policy")
    if value is None:
        return [catalog.finding("HTTP-REFERRER-POLICY-MISSING", resp.url,
                                absent("Referrer-Policy", resp))]
    # A comma-separated list is allowed: the last token the browser knows wins.
    known = [t.strip().lower() for t in value.split(",") if t.strip().lower() in REFERRER_TOKENS]
    if known and known[-1] in UNSAFE_REFERRER:
        return [catalog.finding("HTTP-REFERRER-POLICY-UNSAFE", resp.url,
                                f"Referrer-Policy: {value}", policy=known[-1])]
    return []


def check_permissions_policy(resp: HttpResponse, catalog: Catalog) -> list[Finding]:
    if resp.header("permissions-policy") is not None or resp.header("feature-policy"):
        return []
    return [catalog.finding("HTTP-PERMISSIONS-POLICY-MISSING", resp.url,
                            absent("Permissions-Policy", resp))]


def check_coop(resp: HttpResponse, catalog: Catalog) -> list[Finding]:
    if resp.header("cross-origin-opener-policy") is not None:
        return []
    return [catalog.finding("HTTP-COOP-MISSING", resp.url,
                            absent("Cross-Origin-Opener-Policy", resp))]


def check_version_disclosure(resp: HttpResponse, catalog: Catalog) -> list[Finding]:
    found = []
    for name in VERSION_HEADERS:
        for value in resp.header_all(name):
            if _VERSION_RE.search(value):
                found.append(catalog.finding("HTTP-VERSION-DISCLOSURE", resp.url,
                                             f"{_PRETTY[name]}: {value}", header=_PRETTY[name]))
                break
    return found


# --------------------------------------------------------------------------- #
# Cookies
# --------------------------------------------------------------------------- #
def check_cookies(resp: HttpResponse, catalog: Catalog, *, https: bool) -> list[Finding]:
    found = []
    seen: set[str] = set()
    for header in resp.header_all("set-cookie"):
        cookie = parse_set_cookie(header)
        if cookie is None or cookie.is_deletion or cookie.name in seen:
            continue
        seen.add(cookie.name)
        evidence = f"Set-Cookie: {cookie.masked()}"
        if https and not cookie.secure:
            found.append(catalog.finding("HTTP-COOKIE-NO-SECURE", resp.url, evidence,
                                         cookie=cookie.name))
        if cookie.looks_like_session and not cookie.httponly:
            found.append(catalog.finding("HTTP-COOKIE-NO-HTTPONLY", resp.url, evidence,
                                         cookie=cookie.name))
        if cookie.samesite is None:
            found.append(catalog.finding("HTTP-COOKIE-NO-SAMESITE", resp.url, evidence,
                                         cookie=cookie.name))
    return found


# --------------------------------------------------------------------------- #
# CORS
# --------------------------------------------------------------------------- #
def check_cors(probe: HttpResponse, catalog: Catalog) -> list[Finding]:
    """``probe`` is the answer to a GET sent with Origin: CORS_PROBE_ORIGIN."""
    allow_origin = (probe.header("access-control-allow-origin") or "").strip()
    credentials = (probe.header("access-control-allow-credentials") or "").strip().lower()
    evidence = (f"Request Origin: {CORS_PROBE_ORIGIN}\n"
                f"Access-Control-Allow-Origin: {allow_origin or '(absent)'}\n"
                f"Access-Control-Allow-Credentials: {credentials or '(absent)'}")
    if allow_origin == CORS_PROBE_ORIGIN:
        rule = "HTTP-CORS-REFLECTED-CREDENTIALS" if credentials == "true" else \
            "HTTP-CORS-REFLECTED"
        return [catalog.finding(rule, probe.url, evidence)]
    if allow_origin == "*":
        return [catalog.finding("HTTP-CORS-WILDCARD", probe.url, evidence)]
    return []


def analyze_page(resp: HttpResponse, catalog: Catalog, *, https: bool) -> list[Finding]:
    """Every header check that applies to a page served over ``https`` or not."""
    found: list[Finding] = []
    if https:
        found += check_hsts(resp, catalog)
        found += check_coop(resp, catalog)
    found += check_csp(resp, catalog)
    found += check_clickjacking(resp, catalog)
    found += check_nosniff(resp, catalog)
    found += check_referrer_policy(resp, catalog)
    found += check_permissions_policy(resp, catalog)
    found += check_version_disclosure(resp, catalog)
    found += check_cookies(resp, catalog, https=https)
    return found
