"""The only way config-audit talks HTTP: a read-only client with hard limits.

Safeguards, each enforced here (so no check can bypass them) and tested:

* **Authorisation required**: the client is built from an
  :class:`~config_audit.target.Authorization`; it only sends requests to that
  host. A redirect to another host is never followed: it is returned as
  ``blocked_redirect`` so the audit can report where it pointed.
* **Read-only**: only ``GET`` and ``HEAD``. Anything else raises before a
  socket is opened. No bodies are ever sent.
* **Budget**: at most ``http.max_requests`` requests per client (redirect hops
  included). The HTTP audit needs a handful; the budget turns a bug (a loop)
  into a clean "not checked" instead of hammering the target.
* **Bounded reads**: bodies are streamed and cut at ``http.max_body_kb``.
* **Honest identity**: a User-Agent that names the tool; no evasion.

Certificate verification is off *for this client only*: a header audit must
still work on a site with a broken certificate. Certificate problems are what
the TLS audit reports.

Checks get :class:`HttpResponse`, a small immutable value, never httpx objects:
analysers stay independent of the HTTP library and trivial to test.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import TracebackType
from urllib.parse import urljoin

import httpx

from config_audit.config import HttpSettings
from config_audit.errors import CheckError, ConfigError, InvalidTargetError
from config_audit.log import get_logger
from config_audit.target import Authorization, parse_url

log = get_logger(__name__)

ALLOWED_METHODS = ("GET", "HEAD")
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECTS = 5


class RequestFailedError(CheckError):
    """A request could not be completed (network error, timeout, TLS failure)."""


class BudgetExceededError(CheckError):
    """The per-audit request budget is used up."""


@dataclass(frozen=True)
class HttpResponse:
    url: str
    status: int
    headers: tuple[tuple[str, str], ...]  # (lower-case name, value), repeated names kept
    body: bytes = b""
    truncated: bool = False
    redirects: tuple[str, ...] = ()  # URLs visited before this one
    blocked_redirect: str | None = None  # off-host Location that was NOT followed

    def header(self, name: str) -> str | None:
        """First value of a header (None if absent)."""
        name = name.lower()
        return next((v for k, v in self.headers if k == name), None)

    def header_all(self, name: str) -> list[str]:
        """Every value of a header that may repeat (Set-Cookie, duplicated HSTS...)."""
        name = name.lower()
        return [v for k, v in self.headers if k == name]

    @property
    def is_redirect(self) -> bool:
        return self.status in REDIRECT_STATUSES

    @property
    def location(self) -> str | None:
        """Absolute redirect target, if any."""
        value = (self.header("location") or "").strip()
        return urljoin(self.url, value) if value else None


def parse_header(text: str) -> tuple[str, str]:
    """'Name: value' (from --header) -> (name, value); rejects anything ambiguous."""
    name, sep, value = text.partition(":")
    name, value = name.strip(), value.strip()
    if not sep or not name or not value or any(c in name for c in " \t\r\n") \
            or any(c in value for c in "\r\n"):
        raise ConfigError(f"Invalid header '{text}': use 'Name: value'")
    return name, value


class ReadOnlyHttpClient:
    def __init__(self, auth: Authorization, settings: HttpSettings, *,
                 extra_headers: Mapping[str, str] | None = None,
                 transport: httpx.BaseTransport | None = None) -> None:
        if not isinstance(auth, Authorization):  # the gate cannot be skipped by accident
            raise TypeError("ReadOnlyHttpClient needs an Authorization from authorize()")
        self.host = auth.host
        self.max_requests = settings.max_requests
        self.max_body = settings.max_body_kb * 1024
        self.requests_made = 0
        self._client = httpx.Client(
            timeout=settings.timeout,
            verify=False,  # see module docstring: certificates are the TLS audit's job
            follow_redirects=False,  # redirects are followed by hand, within the host
            headers={"User-Agent": settings.user_agent, **(extra_headers or {})},
            transport=transport,
        )

    def __enter__(self) -> ReadOnlyHttpClient:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    @property
    def remaining(self) -> int:
        return self.max_requests - self.requests_made

    def fetch(self, url: str, *, method: str = "GET", headers: Mapping[str, str] | None = None,
              follow_redirects: bool = True) -> HttpResponse:
        """Request ``url`` and follow redirects while they stay on the authorised host."""
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise ValueError(f"{method} is not allowed: config-audit only sends GET and HEAD")
        self._check_host(url)
        visited: list[str] = []
        current = url
        while True:
            response = self._send(method, current, headers)
            location = response.location
            if not (follow_redirects and response.is_redirect and location):
                return _with_history(response, visited)
            if not self._same_host(location):
                log.debug("Not following redirect off the target: %s -> %s", current, location)
                return _with_history(response, visited, blocked=location)
            if len(visited) >= MAX_REDIRECTS or location in visited or location == current:
                raise RequestFailedError(f"Redirect loop or too many redirects from {url}")
            visited.append(current)
            current = location

    # -- internals --------------------------------------------------------------
    def _same_host(self, url: str) -> bool:
        try:
            return parse_url(url).host == self.host
        except InvalidTargetError:
            return False

    def _check_host(self, url: str) -> None:
        if not self._same_host(url):
            raise ValueError(f"{url} is not on the authorised host {self.host}")

    def _send(self, method: str, url: str, headers: Mapping[str, str] | None) -> HttpResponse:
        if self.requests_made >= self.max_requests:
            raise BudgetExceededError(
                f"Request budget used up ({self.max_requests}, http.max_requests)")
        self.requests_made += 1
        try:
            with self._client.stream(method, url, headers=dict(headers or {})) as resp:
                body, truncated = bytearray(), False
                if method != "HEAD":
                    for chunk in resp.iter_bytes():
                        body += chunk
                        if len(body) > self.max_body:
                            del body[self.max_body:]
                            truncated = True
                            break
        except httpx.HTTPError as exc:
            log.debug("%s %s failed: %s", method, url, exc)
            raise RequestFailedError(f"{method} {url} failed: {type(exc).__name__}: "
                                     f"{str(exc) or 'no details'}") from None
        log.debug("%s %s -> %d", method, url, resp.status_code)
        return HttpResponse(
            url=str(resp.url), status=resp.status_code,
            headers=tuple((k.lower(), v) for k, v in resp.headers.multi_items()),
            body=bytes(body), truncated=truncated,
        )


def _with_history(response: HttpResponse, visited: list[str],
                  blocked: str | None = None) -> HttpResponse:
    return HttpResponse(url=response.url, status=response.status, headers=response.headers,
                        body=response.body, truncated=response.truncated,
                        redirects=tuple(visited), blocked_redirect=blocked)
