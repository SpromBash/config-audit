"""Test helpers: certificates generated on the fly and a real local TLS server.

Nothing leaves 127.0.0.1. Keys are small where the test allows (RSA 1024 is
also the "weak key" case) to keep the suite fast.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

# The real clock, not a fixed date: OpenSSL verifies chains against the real
# time, so certificates must be valid relative to when the tests run.
NOW = datetime.now(timezone.utc).replace(microsecond=0)
PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


@dataclass(frozen=True)
class Issued:
    cert: x509.Certificate
    key: PrivateKey

    @property
    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)

    def write(self, directory: Path, name: str, chain: tuple[Issued, ...] = ()) -> tuple[Path,
                                                                                          Path]:
        """(cert.pem with the chain appended, key.pem)."""
        cert_path, key_path = directory / f"{name}.pem", directory / f"{name}.key"
        pem = b"".join(i.cert.public_bytes(serialization.Encoding.PEM) for i in (self, *chain))
        cert_path.write_bytes(pem)
        key_path.write_bytes(self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        return cert_path, key_path


def make_key(kind: str = "ec") -> PrivateKey:
    if kind.startswith("rsa"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:] or 2048))
    return ec.generate_private_key(ec.SECP256R1())


def issue(common_name: str, *, names: tuple[str, ...] = (), issuer: Issued | None = None,
          key: str = "ec", days_valid: tuple[int, int] = (-30, 365), ca: bool = False) -> Issued:
    """A certificate for ``names`` (DNS names or IPs), signed by ``issuer`` or self-signed."""
    private = make_key(key)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (x509.CertificateBuilder()
               .subject_name(subject)
               .issuer_name(issuer.cert.subject if issuer else subject)
               .public_key(private.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(NOW + timedelta(days=days_valid[0]))
               .not_valid_after(NOW + timedelta(days=days_valid[1]))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if names:
        sans: list[x509.GeneralName] = []
        for n in names:
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(n)))
            except ValueError:
                sans.append(x509.DNSName(n))
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    signer = issuer.key if issuer else private
    return Issued(builder.sign(signer, hashes.SHA256()), private)


@contextmanager
def tls_server(cert: Path, key: Path, *, min_version: ssl.TLSVersion | None = None,
               max_version: ssl.TLSVersion | None = None,
               ciphers: str | None = None) -> Iterator[int]:
    """A TLS server on 127.0.0.1 that completes handshakes and closes. Yields its port."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    if ciphers:
        ctx.set_ciphers(ciphers)
    with warnings.catch_warnings():  # legacy versions on purpose (see tls/probe.py)
        warnings.simplefilter("ignore", DeprecationWarning)
        if min_version:
            ctx.minimum_version = min_version
        if max_version:
            ctx.maximum_version = max_version
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            try:
                conn.settimeout(5)
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                pass  # refused handshakes are the point of many tests
            finally:
                conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(timeout=5)
        listener.close()
