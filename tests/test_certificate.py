"""Certificate analysis on generated certificates (pure: no network)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from config_audit.errors import CheckError
from config_audit.rules import default_catalog
from config_audit.tls import certificate
from tests.conftest import FIXTURES
from tests.tlsutil import NOW, issue

C = default_catalog()
CA = issue("Test CA", ca=True)


def ids(der: bytes, hostname: str = "www.example.com", **kw: int) -> list[str]:
    return [f.id for f in certificate.analyze(der, hostname, "t:443", C, now=NOW,
                                              warning_days=kw.get("warning_days", 30))]


def test_good_certificate_has_no_findings() -> None:
    good = issue("www.example.com", names=("www.example.com", "example.com"), issuer=CA)
    assert ids(good.der) == []
    assert ids(good.der, "example.com") == []


@pytest.mark.parametrize(("days", "expected"), [
    ((-400, -1), ["TLS-CERT-EXPIRED"]),
    ((5, 300), ["TLS-CERT-NOT-YET-VALID"]),
    ((-300, 10), ["TLS-CERT-EXPIRING"]),
    ((-300, 40), []),
])
def test_validity_period(days: tuple[int, int], expected: list[str]) -> None:
    cert = issue("www.example.com", names=("www.example.com",), issuer=CA, days_valid=days)
    assert ids(cert.der) == expected


def test_expiry_messages_and_threshold() -> None:
    cert = issue("www.example.com", names=("www.example.com",), issuer=CA, days_valid=(-300, 10))
    [f] = certificate.analyze(cert.der, "www.example.com", "t:443", C, now=NOW)
    assert f.title == "Certificate expires in 10 days"
    assert (NOW + timedelta(days=10)).strftime("%Y-%m-%d") in f.description
    assert ids(cert.der, warning_days=5) == []


@pytest.mark.parametrize(("names", "hostname", "matches"), [
    (("*.example.com",), "www.example.com", True),
    (("*.example.com",), "example.com", False),  # a wildcard needs one label
    (("*.example.com",), "a.b.example.com", False),  # ...and exactly one
    (("WWW.Example.com",), "www.example.com.", True),  # case and trailing dot
    (("192.0.2.10",), "192.0.2.10", True),
    (("www.example.com",), "192.0.2.10", False),
    ((), "www.example.com", False),  # no SAN: the Common Name is ignored, like browsers do
])
def test_hostname_matching(names: tuple[str, ...], hostname: str, matches: bool) -> None:
    cert = issue("www.example.com", names=names, issuer=CA)
    assert ("TLS-CERT-HOSTNAME-MISMATCH" not in ids(cert.der, hostname)) is matches


def test_mismatch_lists_the_names() -> None:
    cert = issue("shop", names=("shop.example.com", "192.0.2.5"), issuer=CA)
    [f] = certificate.analyze(cert.der, "www.example.com", "t:443", C, now=NOW)
    assert f.title == "Certificate does not match the host name www.example.com"
    assert "valid for shop.example.com, 192.0.2.5 but not" in f.description


def test_self_signed_and_weak_key() -> None:
    selfsigned = issue("www.example.com", names=("www.example.com",))
    assert ids(selfsigned.der) == ["TLS-CERT-SELF-SIGNED"]
    weak = issue("www.example.com", names=("www.example.com",), issuer=CA, key="rsa1024")
    [f] = certificate.analyze(weak.der, "www.example.com", "t:443", C, now=NOW)
    assert (f.id, f.title) == ("TLS-CERT-WEAK-KEY", "Weak certificate key (RSA 1024)")


def test_sha1_signature() -> None:
    # cryptography (rightly) refuses to sign with SHA-1, so this certificate was
    # generated once with the openssl CLI: a leaf for www.example.com signed by
    # "Fixture CA" with sha1WithRSAEncryption, valid until 2126. Only the public
    # certificate is in the repo.
    pem = (FIXTURES / "sha1-signed-leaf.pem").read_bytes()
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)
    [f] = certificate.analyze(der, "www.example.com", "t:443", C, now=NOW)
    assert (f.id, f.title) == ("TLS-CERT-WEAK-SIGNATURE",
                               "Certificate signed with a weak algorithm (SHA1 with RSA)")


def test_issuer_with_same_name_but_other_key_is_not_self_signed() -> None:
    impostor_ca = issue("www.example.com", ca=True)  # same subject as the leaf below
    leaf = issue("www.example.com", names=("www.example.com",), issuer=impostor_ca)
    assert certificate.is_self_signed(leaf.cert) is False  # names match, signature does not


def test_summary_evidence() -> None:
    cert = issue("www.example.com", names=("www.example.com",), issuer=CA, key="rsa2048")
    evidence = certificate.summarize(cert.cert).evidence()
    assert evidence.splitlines()[:2] == ["Subject: www.example.com", "Issuer: Test CA"]
    assert "Key: RSA 2048; signature: sha256" in evidence
    nosan = issue("x", issuer=CA)
    assert "Names: (no Subject Alternative Name)" in certificate.summarize(nosan.cert).evidence()


def test_garbage_is_a_check_error() -> None:
    with pytest.raises(CheckError, match="unreadable certificate"):
        certificate.analyze(b"not a certificate", "x", "t", C)


def test_other_key_types_and_empty_subject() -> None:
    from datetime import timedelta as td

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ed25519

    def build(private: dsa.DSAPrivateKey | ed25519.Ed25519PrivateKey,
              subject: x509.Name) -> bytes:
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(CA.cert.subject)
                   .public_key(private.public_key())
                   .serial_number(1).not_valid_before(NOW - td(days=1))
                   .not_valid_after(NOW + td(days=300))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("x.example")]),
                                  critical=False))
        cert = builder.sign(CA.key, hashes.SHA256())  # signed by the EC test CA
        return cert.public_bytes(serialization.Encoding.DER)

    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "x.example")])
    dsa_der = build(dsa.generate_private_key(2048), name)
    assert ids(dsa_der, "x.example") == ["TLS-CERT-WEAK-KEY"]  # DSA is deprecated for TLS
    ed_der = build(ed25519.Ed25519PrivateKey.generate(), x509.Name([]))
    info = certificate.summarize(certificate.load(ed_der))
    assert (info.key, info.subject) == ("Ed25519", "(empty)")
    assert ids(ed_der, "x.example") == []
