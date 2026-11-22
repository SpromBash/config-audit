"""The HTTP audit: a handful of read-only requests, then the header checks.

Requests (all through :class:`ReadOnlyHttpClient`, so all limits apply):

1. ``GET https://host/path`` - the page whose headers are audited;
2. ``GET http://host/path`` - does plain HTTP redirect to HTTPS?
3. ``GET`` the final page again with ``Origin: <a reserved, non-existent
   origin>`` - does CORS reflect arbitrary origins?

Plus the redirect hops on the same host. What cannot be decided is reported as
"not checked" with the reason, never assumed to be fine.
"""

from __future__ import annotations

from config_audit.errors import CheckError, TargetUnreachableError
from config_audit.http import headers
from config_audit.http.client import HttpResponse, ReadOnlyHttpClient
from config_audit.log import get_logger
from config_audit.models import Area, AuditResult, NotChecked
from config_audit.rules import Catalog, default_catalog
from config_audit.target import WebTarget

log = get_logger(__name__)


def audit_http(target: WebTarget, client: ReadOnlyHttpClient,
               catalog: Catalog | None = None) -> AuditResult:
    catalog = catalog or default_catalog()
    result = AuditResult()
    https_url, http_url = target.with_scheme("https").url, target.with_scheme("http").url

    https_resp, https_error = _try(client, https_url)
    http_resp, http_error = _try(client, http_url)
    if https_resp is None and http_resp is None:
        raise TargetUnreachableError(
            f"Nothing to audit: {https_url} ({https_error}) and {http_url} ({http_error})")

    if https_resp is None:
        assert http_resp is not None
        result.findings.append(catalog.finding(
            "HTTP-NO-HTTPS", http_url,
            f"{https_url}: {https_error}\n{http_url}: HTTP {http_resp.status}"))
        main, https = http_resp, False
    else:
        main, https = https_resp, True
        if http_resp is None:
            result.not_checked.append(NotChecked(
                Area.HTTP, "HTTP to HTTPS redirect", http_url,
                f"plain HTTP is not reachable ({http_error})"))
        elif not _reaches_https(http_resp):
            result.findings.append(catalog.finding(
                "HTTP-NO-REDIRECT-TO-HTTPS", http_url,
                f"GET {http_url} -> HTTP {http_resp.status} at {http_resp.url}"))

    log.info("Auditing headers of %s (HTTP %d)", main.url, main.status)
    if main.blocked_redirect:
        # A redirect to another host: its headers are those of a 301, so page
        # checks (CSP, framing...) would be false positives. Only what applies to
        # redirects is checked; the other host must be audited on its own.
        if https:
            result.findings += headers.check_hsts(main, catalog)
        result.findings += headers.check_version_disclosure(main, catalog)
        result.findings += headers.check_cookies(main, catalog, https=https)
        result.not_checked.append(NotChecked(
            Area.HTTP, "Page security headers", main.url,
            f"the page redirects to another host ({main.blocked_redirect}); "
            "audit that host separately"))
        return result

    result.findings += headers.analyze_page(main, catalog, https=https)

    probe, probe_error = _try(client, main.url, origin=headers.CORS_PROBE_ORIGIN)
    if probe is None:
        result.not_checked.append(NotChecked(Area.HTTP, "CORS origin reflection", main.url,
                                             str(probe_error)))
    else:
        result.findings += headers.check_cors(probe, catalog)
    return result


def _try(client: ReadOnlyHttpClient, url: str,
         origin: str | None = None) -> tuple[HttpResponse | None, CheckError | None]:
    try:
        return client.fetch(url, headers={"Origin": origin} if origin else None), None
    except CheckError as exc:
        log.debug("%s", exc)
        return None, exc


def _reaches_https(resp: HttpResponse) -> bool:
    """The http:// request ended on https:// (on this host or, via a redirect we
    did not follow, on another one such as www.)."""
    if resp.url.startswith("https://"):
        return True
    return bool(resp.blocked_redirect and resp.blocked_redirect.startswith("https://"))
