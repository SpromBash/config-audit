"""TLS handshakes with Python's ``ssl``: the only way config-audit opens TLS connections.

Like the HTTP client, the prober needs an :class:`Authorization` and has a hard
budget (``tls.max_handshakes``). It only performs handshakes and closes the
connection: no application data is ever sent.

Every probe ends in one of three outcomes, kept apart because they mean very
different things in a report:

* the handshake succeeded -> the server accepts that protocol / cipher;
* :class:`HandshakeRejected` -> the server refused it (the good outcome for weak
  options);
* :class:`LocalUnsupported` or :class:`TlsConnectError` (both ``CheckError``) ->
  we could not find out (the local OpenSSL cannot offer it, timeout, refused):
  reported as "not checked", never as "not supported".
"""

from __future__ import annotations

import socket
import ssl
import warnings
from dataclasses import dataclass

from config_audit.config import TlsSettings
from config_audit.errors import CheckError
from config_audit.log import get_logger
from config_audit.target import Authorization, Endpoint, is_ip

log = get_logger(__name__)

# (label, version, ssl.HAS_* flag): what the local OpenSSL can offer at all.
PROTOCOLS = (
    ("SSLv3", ssl.TLSVersion.SSLv3, "HAS_SSLv3"),
    ("TLS 1.0", ssl.TLSVersion.TLSv1, "HAS_TLSv1"),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1, "HAS_TLSv1_1"),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2, "HAS_TLSv1_2"),
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3, "HAS_TLSv1_3"),
)
# Errors that mean "our side cannot do this", not "the server refused".
_LOCAL_REASONS = {"NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE", "NO_SUITABLE_KEY_SHARE"}
# Security level 0 lets the client OFFER legacy protocols and ciphers so we can
# find out whether the server accepts them. It never weakens anything else.
LEGACY_CIPHERS = "ALL:COMPLEMENTOFALL:@SECLEVEL=0"


class LocalUnsupported(CheckError):
    """The local OpenSSL cannot offer this protocol or cipher family."""


class TlsConnectError(CheckError):
    """No TLS answer: connection refused, timeout, DNS failure..."""


class HandshakeRejected(Exception):
    """The server refused the handshake (alert, reset, wrong version...)."""


@dataclass(frozen=True)
class Handshake:
    protocol: str  # "TLSv1.2"
    cipher: str  # OpenSSL name, e.g. "ECDHE-RSA-AES128-GCM-SHA256"
    bits: int
    cert_der: bytes | None  # the leaf certificate as sent by the server


def lowest_local_version() -> ssl.TLSVersion:
    for _, version, flag in PROTOCOLS:
        if getattr(ssl, flag, False):
            return version
    return ssl.TLSVersion.TLSv1_2  # pragma: no cover  # every OpenSSL has TLS 1.2


class TlsProber:
    def __init__(self, auth: Authorization, settings: TlsSettings, *,
                 server_name: str | None = None) -> None:
        if not isinstance(auth, Authorization):  # the gate cannot be skipped by accident
            raise TypeError("TlsProber needs an Authorization from authorize()")
        self.host = auth.host
        self.settings = settings
        # SNI: the name clients use (an IP is never sent as SNI).
        name = server_name or auth.host
        self.server_name = None if is_ip(name) else name
        self.handshakes = 0

    # -- contexts ------------------------------------------------------------------
    def context(self, *, version: ssl.TLSVersion | None = None, ciphers: str | None = None,
                max_version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
        """A probing context: no verification, legacy offers allowed."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # probing: the certificate is analysed separately
        try:
            ctx.set_ciphers(ciphers or LEGACY_CIPHERS)
        except ssl.SSLError:
            raise LocalUnsupported(f"the local OpenSSL ({ssl.OPENSSL_VERSION}) has no "
                                   f"cipher suites for '{ciphers}'") from None
        if ciphers and not [c for c in ctx.get_ciphers() if c["protocol"] != "TLSv1.3"]:
            # get_ciphers() always lists the TLS 1.3 suites (set_ciphers does not
            # control them): only pre-1.3 suites tell whether the family exists.
            raise LocalUnsupported(f"the local OpenSSL ({ssl.OPENSSL_VERSION}) has no "
                                   f"cipher suites for '{ciphers}'")
        try:
            # Python deprecates SSLv3/TLS 1.0/1.1; offering them is the whole point
            # of asking whether the server still accepts them. Silenced here only.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                if version is not None:
                    ctx.minimum_version = ctx.maximum_version = version
                else:
                    ctx.minimum_version = lowest_local_version()
                    if max_version is not None:
                        ctx.maximum_version = max_version
        except ValueError as exc:
            raise LocalUnsupported(f"the local OpenSSL cannot use that protocol: {exc}") \
                from None
        return ctx

    def verifying_context(self) -> ssl.SSLContext:
        """System trust store (+ tls.ca_file); host name is checked separately."""
        ctx = ssl.create_default_context(
            cafile=str(self.settings.ca_file) if self.settings.ca_file else None)
        if self.settings.ca_file:
            ctx.load_default_certs()  # the extra CA adds to the system store
        ctx.check_hostname = False
        return ctx

    # -- probes --------------------------------------------------------------------
    def handshake(self, endpoint: Endpoint, ctx: ssl.SSLContext) -> Handshake:
        if endpoint.host != self.host:
            raise ValueError(f"{endpoint} is not on the authorised host {self.host}")
        if self.handshakes >= self.settings.max_handshakes:
            raise CheckError(f"Handshake budget used up ({self.settings.max_handshakes}, "
                             "tls.max_handshakes)")
        self.handshakes += 1
        try:
            sock = socket.create_connection((endpoint.host, endpoint.port),
                                            timeout=self.settings.timeout)
        except OSError as exc:
            raise TlsConnectError(f"cannot connect to {endpoint}: "
                                  f"{exc.strerror or exc}") from None
        try:
            with ctx.wrap_socket(sock, server_hostname=self.server_name) as tls:
                cipher = tls.cipher()
                return Handshake(protocol=tls.version() or "?", cipher=cipher[0] if cipher
                                 else "?", bits=cipher[2] if cipher else 0,
                                 cert_der=tls.getpeercert(binary_form=True))
        except ssl.SSLCertVerificationError:
            raise  # handled by verify_chain()
        except ssl.SSLError as exc:
            reason = getattr(exc, "reason", None) or ""
            if reason in _LOCAL_REASONS:
                raise LocalUnsupported(f"the local OpenSSL refused to offer it ({reason})") \
                    from None
            raise HandshakeRejected(reason or str(exc)) from None
        except TimeoutError:
            raise TlsConnectError(f"{endpoint}: handshake timed out") from None
        except OSError as exc:  # reset / closed by the server mid-handshake = refusal
            raise HandshakeRejected(f"connection closed by the server ({exc})") from None
        finally:
            sock.close()

    def verify_chain(self, endpoint: Endpoint) -> str | None:
        """None if the chain is trusted, else OpenSSL's reason ("self-signed
        certificate", "unable to get local issuer certificate"...)."""
        try:
            self.handshake(endpoint, self.verifying_context())
        except ssl.SSLCertVerificationError as exc:
            return str(exc.verify_message or exc.reason or exc)
        except HandshakeRejected as exc:
            # A modern client context may simply be refused by a legacy-only
            # server: then trust could not be evaluated.
            raise CheckError(f"verifying handshake refused ({exc})") from None
        return None
