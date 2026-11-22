"""The native TLS audit of one endpoint.

Handshakes, in order (about 13, all through :class:`TlsProber`):

1. one normal handshake: negotiated protocol and cipher, and the certificate;
2. one per protocol (SSLv3 ... TLS 1.3), pinning min = max version;
3. if anything below TLS 1.3 is accepted, one per weak cipher family, offering
   only that family (and at most TLS 1.2, where cipher lists apply);
4. one verifying handshake against the system trust store (+ ``tls.ca_file``).

What the local OpenSSL cannot offer (SSLv3, RC4, 3DES... in OpenSSL 3) is
reported as "not checked" with a pointer to the nmap engine, never as "not
supported by the server".
"""

from __future__ import annotations

import ssl
from datetime import datetime

from config_audit.errors import CheckError, TargetUnreachableError
from config_audit.log import get_logger
from config_audit.models import Area, AuditResult, NotChecked
from config_audit.rules import Catalog, default_catalog
from config_audit.target import Endpoint
from config_audit.tls import certificate
from config_audit.tls.nmap import NmapScanner
from config_audit.tls.nmap import analyze as nmap_analyze
from config_audit.tls.probe import PROTOCOLS, HandshakeRejected, LocalUnsupported, TlsProber

log = get_logger(__name__)

# (label, OpenSSL cipher string, rule). Each probe offers ONLY that family.
CIPHER_PROBES = (
    ("RC4", "RC4", "TLS-WEAK-CIPHER"),
    ("3DES", "3DES", "TLS-WEAK-CIPHER"),
    ("single DES", "DES", "TLS-WEAK-CIPHER"),
    ("EXPORT", "EXP", "TLS-WEAK-CIPHER"),
    ("NULL encryption", "eNULL", "TLS-WEAK-CIPHER"),
    ("anonymous key exchange", "aNULL", "TLS-WEAK-CIPHER"),
    ("static RSA key exchange", "kRSA", "TLS-NO-FORWARD-SECRECY"),
)
NMAP_HINT = "; run with --engine nmap on Kali for a full cipher enumeration"
# Trust errors already covered by a more specific certificate rule. Not
# "self-signed": OpenSSL also says "self-signed certificate IN CERTIFICATE CHAIN"
# for an unknown root, which is an untrusted chain. A self-signed LEAF is
# detected from the certificate itself instead.
_COVERED = ("expired", "not yet valid")


def audit_tls(endpoint: Endpoint, prober: TlsProber, catalog: Catalog | None = None, *,
              now: datetime | None = None, nmap: NmapScanner | None = None) -> AuditResult:
    """Audit one endpoint. With ``nmap``, protocols and ciphers come from nmap's
    full enumeration (falling back to the native probes if nmap fails); the
    certificate is always analysed natively."""
    catalog = catalog or default_catalog()
    result = AuditResult()
    target = str(endpoint)

    try:
        main = prober.handshake(endpoint, prober.context())
    except (HandshakeRejected, CheckError) as exc:
        raise TargetUnreachableError(f"No TLS handshake with {target}: {exc}") from None
    log.info("TLS with %s: %s, %s (%d bits)", target, main.protocol, main.cipher, main.bits)

    enumerated = False
    if nmap is not None:
        try:
            scan = nmap.scan(endpoint)
            result.findings += nmap_analyze(scan, target, catalog)
            enumerated = True
            for key in scan.unknown_protocols:
                result.not_checked.append(NotChecked(
                    Area.TLS, f"{key} support", target,
                    "unknown protocol name in nmap's output: not evaluated"))
        except CheckError as exc:
            result.not_checked.append(NotChecked(
                Area.TLS, "nmap ssl-enum-ciphers", target,
                f"{exc}; the native probes were used instead"))
    if not enumerated:
        _native_protocols_and_ciphers(endpoint, prober, catalog, result)
    _certificate(endpoint, prober, catalog, result, main.cert_der, now)
    return result


def _native_protocols_and_ciphers(endpoint: Endpoint, prober: TlsProber, catalog: Catalog,
                                  result: AuditResult) -> None:
    target = str(endpoint)
    supported: dict[str, bool] = {}
    for label, version, _ in PROTOCOLS:
        try:
            hs = prober.handshake(endpoint, prober.context(version=version))
        except HandshakeRejected:
            supported[label] = False
            continue
        except CheckError as exc:
            hint = NMAP_HINT if isinstance(exc, LocalUnsupported) else ""
            result.not_checked.append(NotChecked(Area.TLS, f"{label} support", target,
                                                 f"{exc}{hint}"))
            continue
        supported[label] = True
        evidence = f"Handshake with {label} accepted (cipher {hs.cipher})"
        if label == "SSLv3":
            result.findings.append(catalog.finding("TLS-PROTOCOL-SSL", target, evidence,
                                                   protocol=label))
        elif label in ("TLS 1.0", "TLS 1.1"):
            result.findings.append(catalog.finding("TLS-PROTOCOL-LEGACY", target, evidence,
                                                   protocol=label))
    modern = [supported.get("TLS 1.2"), supported.get("TLS 1.3")]
    if modern == [False, False]:
        result.findings.append(catalog.finding(
            "TLS-NO-MODERN-PROTOCOL", target,
            "Handshakes pinned to TLS 1.2 and to TLS 1.3 were both refused"))
    elif supported.get("TLS 1.2") and supported.get("TLS 1.3") is False:
        result.findings.append(catalog.finding("TLS-NO-TLS13", target,
                                               "Handshake pinned to TLS 1.3 was refused"))

    # -- weak cipher families (they only exist below TLS 1.3) --------------------
    if any(supported.get(label) for label in ("SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2")):
        for label, spec, rule in CIPHER_PROBES:
            try:
                ctx = prober.context(ciphers=spec + ":@SECLEVEL=0",
                                     max_version=ssl.TLSVersion.TLSv1_2)
                hs = prober.handshake(endpoint, ctx)
            except HandshakeRejected:
                continue
            except CheckError as exc:
                hint = NMAP_HINT if isinstance(exc, LocalUnsupported) else ""
                result.not_checked.append(NotChecked(Area.TLS, f"{label} cipher suites",
                                                     target, f"{exc}{hint}"))
                continue
            result.findings.append(catalog.finding(
                rule, target, f"Offering only {label} suites: the server accepted "
                              f"{hs.cipher} ({hs.protocol})", cipher=hs.cipher))

def _certificate(endpoint: Endpoint, prober: TlsProber, catalog: Catalog, result: AuditResult,
                 cert_der: bytes | None, now: datetime | None) -> None:
    target = str(endpoint)
    hostname = prober.server_name or endpoint.host
    if cert_der is None:
        result.not_checked.append(NotChecked(Area.TLS, "Certificate", target,
                                             "the server sent no certificate"))
        return
    try:
        result.findings += certificate.analyze(
            cert_der, hostname, target, catalog, now=now,
            warning_days=prober.settings.expiry_warning_days)
    except CheckError as exc:
        result.not_checked.append(NotChecked(Area.TLS, "Certificate", target, str(exc)))
        return

    try:
        reason = prober.verify_chain(endpoint)
    except CheckError as exc:
        result.not_checked.append(NotChecked(Area.TLS, "Certificate chain trust", target,
                                             str(exc)))
        return
    leaf = certificate.load(cert_der)
    if reason and not certificate.is_self_signed(leaf) \
            and not any(c in reason.lower() for c in _COVERED):
        result.findings.append(catalog.finding(
            "TLS-CERT-UNTRUSTED", target,
            certificate.summarize(leaf).evidence() + f"\nVerification: {reason}",
            reason=reason))
