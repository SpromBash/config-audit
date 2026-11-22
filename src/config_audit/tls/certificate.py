"""Certificate analysis: a pure function over the DER bytes the server sent.

Uses ``cryptography`` because the standard library only decodes a certificate
after it has been verified, and an unverifiable certificate is exactly the one
worth inspecting. The clock is a parameter, so expiry is tested exactly.

Host name matching follows RFC 6125 as browsers apply it: only Subject
Alternative Names count (the Common Name is ignored), and a wildcard covers
exactly one left-most label (``*.example.com`` matches ``www.example.com``,
not ``example.com`` nor ``a.b.example.com``).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.x509.oid import NameOID

from config_audit.errors import CheckError
from config_audit.models import Finding
from config_audit.rules import Catalog
from config_audit.target import is_ip

MIN_RSA_BITS = 2048
MIN_EC_BITS = 256
WEAK_HASHES = ("md5", "sha1")


@dataclass(frozen=True)
class CertSummary:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    names: tuple[str, ...]  # SAN DNS names and IPs
    key: str  # "RSA 2048", "EC secp256r1 256"...
    signature: str  # "sha256", "sha1"... or the algorithm name

    def evidence(self) -> str:
        return (f"Subject: {self.subject}\nIssuer: {self.issuer}\n"
                f"Valid: {self.not_before:%Y-%m-%d} to {self.not_after:%Y-%m-%d}\n"
                f"Names: {', '.join(self.names) or '(no Subject Alternative Name)'}\n"
                f"Key: {self.key}; signature: {self.signature}")


def load(der: bytes) -> x509.Certificate:
    try:
        return x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise CheckError(f"the server sent an unreadable certificate ({exc})") from None


def summarize(cert: x509.Certificate) -> CertSummary:
    return CertSummary(
        subject=_name(cert.subject), issuer=_name(cert.issuer),
        not_before=cert.not_valid_before_utc, not_after=cert.not_valid_after_utc,
        names=tuple(_san_names(cert)), key=_key_description(cert)[0],
        signature=_signature_hash(cert) or cert.signature_algorithm_oid.dotted_string)


def analyze(der: bytes, hostname: str, target: str, catalog: Catalog, *,
            now: datetime | None = None, warning_days: int = 30) -> list[Finding]:
    cert = load(der)
    info = summarize(cert)
    evidence = info.evidence()
    now = now or datetime.now(timezone.utc)
    found: list[Finding] = []

    if now > info.not_after:
        found.append(catalog.finding("TLS-CERT-EXPIRED", target, evidence,
                                     date=f"{info.not_after:%Y-%m-%d}"))
    elif now < info.not_before:
        found.append(catalog.finding("TLS-CERT-NOT-YET-VALID", target, evidence,
                                     date=f"{info.not_before:%Y-%m-%d}"))
    else:
        days = (info.not_after - now).days
        if days < warning_days:
            found.append(catalog.finding("TLS-CERT-EXPIRING", target, evidence,
                                         days=str(days), date=f"{info.not_after:%Y-%m-%d}"))

    if is_self_signed(cert):
        found.append(catalog.finding("TLS-CERT-SELF-SIGNED", target, evidence))

    if not hostname_matches(hostname, cert):
        found.append(catalog.finding("TLS-CERT-HOSTNAME-MISMATCH", target, evidence,
                                     hostname=hostname,
                                     names=", ".join(info.names) or "no names (no SAN)"))

    key, weak = _key_description(cert)
    if weak:
        found.append(catalog.finding("TLS-CERT-WEAK-KEY", target, evidence, key=key))

    algorithm = _signature_hash(cert)
    if algorithm in WEAK_HASHES and not is_self_signed(cert):
        # A self-signed certificate's own signature is not what clients rely on;
        # it is already reported as self-signed.
        found.append(catalog.finding("TLS-CERT-WEAK-SIGNATURE", target, evidence,
                                     algorithm=f"{algorithm.upper()} with "
                                               f"{key.split()[0]}"))
    return found


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def is_self_signed(cert: x509.Certificate) -> bool:
    if cert.issuer != cert.subject:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
        return False
    return True


def hostname_matches(hostname: str, cert: x509.Certificate) -> bool:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False  # browsers ignore the Common Name: no SAN means no valid name
    if is_ip(hostname):
        address = ipaddress.ip_address(hostname)
        return address in san.get_values_for_type(x509.IPAddress)
    host = hostname.lower().rstrip(".")
    return any(_dns_match(pattern.lower().rstrip("."), host)
               for pattern in san.get_values_for_type(x509.DNSName))


def _dns_match(pattern: str, host: str) -> bool:
    if pattern.startswith("*."):
        first, _, rest = host.partition(".")
        return bool(first) and rest == pattern[2:]
    return pattern == host


def _san_names(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [*san.get_values_for_type(x509.DNSName),
            *(str(ip) for ip in san.get_values_for_type(x509.IPAddress))]


def _name(name: x509.Name) -> str:
    cn = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if cn:
        return str(cn[0].value)
    return name.rfc4514_string() or "(empty)"


def _key_description(cert: x509.Certificate) -> tuple[str, bool]:
    """('RSA 1024', weak?)"""
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}", key.key_size < MIN_RSA_BITS
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name} {key.curve.key_size}", key.curve.key_size < MIN_EC_BITS
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}", True  # DSA is deprecated for TLS certificates
    return type(key).__name__.replace("PublicKey", ""), False  # Ed25519, Ed448


def _signature_hash(cert: x509.Certificate) -> str | None:
    try:
        algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return None
    return algorithm.name if algorithm is not None else None  # Ed25519 has no separate hash
