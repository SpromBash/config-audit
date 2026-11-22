"""Targets and the authorisation (scope) gate.

* :func:`parse_url` -> :class:`WebTarget` for the HTTP audit, :func:`parse_endpoint`
  -> :class:`Endpoint` (host + port) for the TLS audit. Anything ambiguous is
  rejected instead of guessed: the target defines what the tool may touch.
* :func:`authorize` is the ethical gate and returns an :class:`Authorization`.
  The network clients (HTTP here, TLS in tls/) require one to be built, so no
  code path can open a connection without passing the gate first.
* The host must match an entry of ``scope`` (hostname incl. subdomains, IP or
  CIDR) or the user must pass ``--authorized``. DNS is never resolved to
  decide: authorising ``192.0.2.10`` does not authorise ``app.example.com``
  even if it points there. Explicit beats clever.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from config_audit.errors import InvalidTargetError, ScopeError

DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")  # "_" appears in real lab names


@dataclass(frozen=True)
class WebTarget:
    scheme: str
    host: str
    port: int
    path: str

    @property
    def origin(self) -> str:
        return make_origin(self.scheme, self.host, self.port)

    @property
    def url(self) -> str:
        return self.origin + self.path

    def with_scheme(self, scheme: str) -> WebTarget:
        """The same host on the other scheme, with that scheme's default port
        (http://example.com:8080 -> https://example.com)."""
        port = self.port if scheme == self.scheme else DEFAULT_PORTS[scheme]
        return WebTarget(scheme, self.host, port, self.path)


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int

    def __str__(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


@dataclass(frozen=True)
class Authorization:
    """Proof that :func:`authorize` accepted ``host``. Required by network clients."""

    host: str
    reason: str  # "in scope (example.com)" or "--authorized given by the user"


def make_origin(scheme: str, host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host else host  # IPv6 literal
    return f"{scheme}://{shown}" if port == DEFAULT_PORTS[scheme] else \
        f"{scheme}://{shown}:{port}"


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def parse_url(text: str) -> WebTarget:
    """A URL to audit. A bare host gets https://: configuration audits are about
    the HTTPS site (the HTTP audit also checks the http:// redirect itself)."""
    raw = text.strip()
    if not raw:
        raise InvalidTargetError("Empty target")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise InvalidTargetError(f"Invalid URL '{text}': {exc}") from None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise InvalidTargetError(f"Unsupported scheme '{scheme}' in '{text}': use http or https")
    if parts.username is not None or parts.password is not None:
        raise InvalidTargetError(
            "Credentials in the URL are not accepted (they would end up in logs and "
            "reports): use --header 'Authorization: ...' instead")
    if not parts.hostname:
        raise InvalidTargetError(f"No host in '{text}'")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return WebTarget(scheme, normalize_host(parts.hostname),
                     port if port is not None else DEFAULT_PORTS[scheme], path)


def parse_endpoint(text: str, default_port: int = 443) -> Endpoint:
    """host, host:port, [IPv6]:port, a bare IPv6 address or a URL -> Endpoint."""
    raw = text.strip()
    if not raw:
        raise InvalidTargetError("Empty target")
    if "://" in raw:
        web = parse_url(raw)
        return Endpoint(web.host, web.port)
    host, port_text = raw, ""
    if raw.startswith("["):  # [2001:db8::1]:8443
        host, sep, rest = raw[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise InvalidTargetError(f"Invalid endpoint '{text}'")
        port_text = rest[1:]
    elif raw.count(":") == 1:  # host:port (a bare IPv6 address has several colons)
        host, port_text = raw.split(":")
    port = default_port
    if port_text:
        if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            raise InvalidTargetError(f"Invalid port in '{text}'")
        port = int(port_text)
    return Endpoint(normalize_host(host), port)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def normalize_host(host: str) -> str:
    """Lower-case hostname (IDNA-encoded) or canonical IP; raises if invalid."""
    value = host.strip().strip("[]").rstrip(".").lower()
    if is_ip(value):
        return str(ipaddress.ip_address(value))
    try:
        ascii_host = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise InvalidTargetError(f"Invalid hostname '{host}'") from None
    labels = ascii_host.split(".")
    if not ascii_host or len(ascii_host) > 253 or not all(_LABEL_RE.match(lb) for lb in labels):
        raise InvalidTargetError(f"Invalid hostname '{host}'")
    return ascii_host


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #
def normalize_scope_entry(entry: str) -> str:
    """Canonical scope entry: hostname, IP or CIDR network.

    Accepts a URL or host:port too (only the host counts) and a leading ``*.``
    (hostnames already include their subdomains).
    """
    value = entry.strip()
    if "/" in value and "://" not in value:
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise InvalidTargetError(f"Invalid scope entry '{entry}'") from None
    if value.startswith("*."):
        value = value[2:]
    if not value:
        raise InvalidTargetError(f"Invalid scope entry '{entry}'")
    return parse_endpoint(value).host


def scope_match(host: str, scope: tuple[str, ...]) -> str | None:
    """The scope entry that covers ``host``, or None."""
    host = normalize_host(host)
    if is_ip(host):
        address = ipaddress.ip_address(host)
        for entry in scope:
            if "/" in entry:
                if address in ipaddress.ip_network(entry):
                    return entry
            elif entry == host:
                return entry
        return None
    for entry in scope:
        if "/" in entry or is_ip(entry):
            continue
        if host == entry or host.endswith("." + entry):
            return entry
    return None


def authorize(host: str, scope: tuple[str, ...], *, authorized_flag: bool) -> Authorization:
    """The ethical gate: an Authorization for ``host``, or ScopeError."""
    host = normalize_host(host)
    entry = scope_match(host, scope)
    if entry is not None:
        return Authorization(host, f"in scope ({entry})")
    if authorized_flag:
        return Authorization(host, "--authorized given by the user")
    raise ScopeError(
        f"'{host}' is not in your authorised scope. config-audit only audits systems you "
        "are authorised to test: add it to 'scope' in your config (hostname, IP or CIDR), "
        "or pass --authorized if you ARE authorised.")
