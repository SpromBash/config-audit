"""The TLS audit against real TLS servers on 127.0.0.1 (no internet).

Each test starts a server with a generated certificate and a given protocol /
cipher configuration, and runs the real prober against it.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import replace
from pathlib import Path

import pytest

from config_audit.config import TlsSettings, load_config
from config_audit.errors import CheckError, TargetUnreachableError
from config_audit.models import AuditResult
from config_audit.target import Authorization, Endpoint
from config_audit.tls.audit import audit_tls
from config_audit.tls.probe import Handshake, HandshakeRejected, LocalUnsupported, TlsProber
from tests.tlsutil import NOW, Issued, issue, tls_server

AUTH = Authorization("127.0.0.1", "test")
CA = issue("Test CA", ca=True)


@pytest.fixture()
def settings(tmp_path: Path) -> TlsSettings:
    ca_file = tmp_path / "ca.pem"
    CA.write(tmp_path, "ca")
    base = load_config(search_user_config=False).tls
    return replace(base, ca_file=ca_file, timeout=5)  # trust the test CA


def leaf(days_valid: tuple[int, int] = (-30, 365)) -> Issued:
    return issue("localhost", names=("127.0.0.1", "localhost"), issuer=CA,
                 days_valid=days_valid)


def run(cert: Issued, tmp_path: Path, settings: TlsSettings, *,
        min_version: ssl.TLSVersion | None = None, max_version: ssl.TLSVersion | None = None,
        ciphers: str | None = None) -> tuple[AuditResult, TlsProber]:
    chain = (CA,) if cert.cert.issuer == CA.cert.subject else ()
    cert_path, key_path = cert.write(tmp_path, "server", chain)
    with tls_server(cert_path, key_path, min_version=min_version, max_version=max_version,
                    ciphers=ciphers) as port:
        prober = TlsProber(AUTH, settings)
        return audit_tls(Endpoint("127.0.0.1", port), prober, now=NOW), prober


def ids(result: AuditResult) -> list[str]:
    return [f.id for f in result.findings]


def test_modern_server_has_no_findings(tmp_path: Path, settings: TlsSettings) -> None:
    result, prober = run(leaf(), tmp_path, settings, min_version=ssl.TLSVersion.TLSv1_2)
    assert ids(result) == []
    # honest about what the local OpenSSL cannot test (SSLv3, RC4, 3DES, DES, EXPORT)
    not_checked = {n.check: n.reason for n in result.not_checked}
    assert "SSLv3 support" in not_checked
    assert "RC4 cipher suites" in not_checked
    assert not_checked["RC4 cipher suites"].endswith("run with --engine nmap on Kali for a "
                                                     "full cipher enumeration")
    assert prober.handshakes <= prober.settings.max_handshakes


def test_tls12_only_server(tmp_path: Path, settings: TlsSettings) -> None:
    result, _ = run(leaf(), tmp_path, settings, min_version=ssl.TLSVersion.TLSv1_2,
                    max_version=ssl.TLSVersion.TLSv1_2)
    assert ids(result) == ["TLS-NO-TLS13"]


def test_static_rsa_cipher_is_reported(tmp_path: Path, settings: TlsSettings) -> None:
    rsa_leaf = issue("localhost", names=("127.0.0.1",), issuer=CA, key="rsa2048")
    result, _ = run(rsa_leaf, tmp_path, settings, max_version=ssl.TLSVersion.TLSv1_2,
                    ciphers="AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256")
    [finding] = [f for f in result.findings if f.id == "TLS-NO-FORWARD-SECRECY"]
    assert finding.params["cipher"] == "AES128-GCM-SHA256"
    assert "the server accepted AES128-GCM-SHA256 (TLSv1.2)" in finding.evidence


def test_legacy_protocols_are_reported(tmp_path: Path, settings: TlsSettings) -> None:
    rsa_leaf = issue("localhost", names=("127.0.0.1",), issuer=CA, key="rsa2048")
    try:
        result, _ = run(rsa_leaf, tmp_path, settings, min_version=ssl.TLSVersion.TLSv1,
                        max_version=ssl.TLSVersion.TLSv1_1,
                        ciphers="ECDHE-RSA-AES128-SHA:@SECLEVEL=0")
    except TargetUnreachableError:  # pragma: no cover  # depends on the local OpenSSL build
        pytest.skip("this OpenSSL build cannot serve TLS 1.0/1.1 even at security level 0")
    assert ids(result) == ["TLS-PROTOCOL-LEGACY", "TLS-PROTOCOL-LEGACY",
                           "TLS-NO-MODERN-PROTOCOL"]
    assert [f.params["protocol"] for f in result.findings[:2]] == ["TLS 1.0", "TLS 1.1"]
    # the verifying (modern) handshake is refused: trust is "not checked", not "fine"
    assert "Certificate chain trust" in [n.check for n in result.not_checked]


def test_self_signed_is_reported_once(tmp_path: Path, settings: TlsSettings) -> None:
    selfsigned = issue("localhost", names=("127.0.0.1",))
    result, _ = run(selfsigned, tmp_path, settings)
    assert ids(result) == ["TLS-CERT-SELF-SIGNED"]  # not again as "untrusted chain"


def test_expired_is_not_duplicated_as_untrusted(tmp_path: Path, settings: TlsSettings) -> None:
    result, _ = run(leaf(days_valid=(-400, -2)), tmp_path, settings)
    assert ids(result) == ["TLS-CERT-EXPIRED"]


def test_untrusted_chain(tmp_path: Path, settings: TlsSettings) -> None:
    other_ca = issue("Unknown CA", ca=True)
    cert = issue("localhost", names=("127.0.0.1",), issuer=other_ca)
    cert_path, key_path = cert.write(tmp_path, "server", (other_ca,))
    with tls_server(cert_path, key_path) as port:
        result = audit_tls(Endpoint("127.0.0.1", port), TlsProber(AUTH, settings), now=NOW)
    [finding] = result.findings
    assert finding.id == "TLS-CERT-UNTRUSTED"
    assert "self-signed certificate in certificate chain" in finding.params["reason"]


def test_hostname_mismatch_and_sni(tmp_path: Path, settings: TlsSettings) -> None:
    cert = issue("shop", names=("shop.example.com",), issuer=CA)
    result, _ = run(cert, tmp_path, settings)
    assert ids(result) == ["TLS-CERT-HOSTNAME-MISMATCH"]
    assert result.findings[0].params["hostname"] == "127.0.0.1"
    # with the name clients use, it matches (and that name is sent as SNI)
    cert_path, key_path = cert.write(tmp_path, "server", (CA,))
    with tls_server(cert_path, key_path) as port:
        prober = TlsProber(AUTH, settings, server_name="shop.example.com")
        assert prober.server_name == "shop.example.com"
        assert audit_tls(Endpoint("127.0.0.1", port), prober, now=NOW).findings == []


def test_closed_port_is_unreachable(settings: TlsSettings) -> None:
    with socket.socket() as s:  # a port that was free a moment ago
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(TargetUnreachableError, match="No TLS handshake") as info:
        audit_tls(Endpoint("127.0.0.1", port), TlsProber(AUTH, settings))
    assert info.value.exit_code == 5


def test_not_tls_is_unreachable(settings: TlsSettings) -> None:
    import threading
    listener = socket.create_server(("127.0.0.1", 0))

    def plain() -> None:  # answers like an HTTP server, not TLS
        conn, _ = listener.accept()
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        conn.close()

    threading.Thread(target=plain, daemon=True).start()
    try:
        with pytest.raises(TargetUnreachableError, match="No TLS handshake"):
            audit_tls(Endpoint("127.0.0.1", listener.getsockname()[1]),
                      TlsProber(AUTH, settings))
    finally:
        listener.close()


def test_budget_turns_into_not_checked(tmp_path: Path, settings: TlsSettings) -> None:
    result, prober = run(leaf(), tmp_path, replace(settings, max_handshakes=4))
    assert prober.handshakes == 4
    reasons = [n.reason for n in result.not_checked]
    assert any("Handshake budget used up (4, tls.max_handshakes)" in r for r in reasons)


def test_prober_requires_authorization_and_stays_on_host(settings: TlsSettings) -> None:
    with pytest.raises(TypeError, match="needs an Authorization"):
        TlsProber("127.0.0.1", settings)  # type: ignore[arg-type]  # on purpose
    prober = TlsProber(AUTH, settings)
    with pytest.raises(ValueError, match="not on the authorised host 127.0.0.1"):
        prober.handshake(Endpoint("192.0.2.1", 443), prober.context())
    assert prober.handshakes == 0
    with pytest.raises(CheckError, match="no cipher suites for 'RC4"):
        prober.context(ciphers="RC4:@SECLEVEL=0")


def test_hung_server_times_out_as_not_checked(settings: TlsSettings) -> None:
    """A server that accepts TCP but never answers the handshake must not hang the audit."""
    listener = socket.create_server(("127.0.0.1", 0))  # accepts (backlog), never speaks
    try:
        prober = TlsProber(AUTH, replace(settings, timeout=1))
        with pytest.raises(CheckError, match="handshake timed out"):
            prober.handshake(Endpoint("127.0.0.1", listener.getsockname()[1]),
                             prober.context())
    finally:
        listener.close()


# --------------------------------------------------------------------------- #
# Decision logic with a scripted prober (cases a real OpenSSL 3 cannot produce)
# --------------------------------------------------------------------------- #
class ScriptedProber(TlsProber):
    """Answers handshakes from a script: label -> Handshake or exception."""

    def __init__(self, settings: TlsSettings, script: dict[str, object],
                 trust: str | None = None) -> None:
        super().__init__(AUTH, settings)
        self.script, self.trust = script, trust
        self.labels: dict[int, str] = {}  # id(context) -> what it was built for

    def context(self, *, version: ssl.TLSVersion | None = None, ciphers: str | None = None,
                max_version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.labels[id(ctx)] = version.name if version else (ciphers or "main")
        return ctx

    def handshake(self, endpoint: Endpoint, ctx: ssl.SSLContext) -> Handshake:
        outcome = self.script.get(self.labels[id(ctx)], HandshakeRejected("refused"))
        if isinstance(outcome, Exception):
            raise outcome
        assert isinstance(outcome, Handshake)
        return outcome

    def verify_chain(self, endpoint: Endpoint) -> str | None:
        return self.trust


GOOD_DER = issue("localhost", names=("127.0.0.1",), issuer=CA).der


def hs(protocol: str = "TLSv1.3", der: bytes | None = GOOD_DER) -> Handshake:
    return Handshake(protocol, "TLS_AES_128_GCM_SHA256", 128, der)


def test_sslv3_accepted_is_high(settings: TlsSettings) -> None:
    prober = ScriptedProber(settings, {"main": hs(), "SSLv3": hs("SSLv3"),
                                       "TLSv1_2": hs("TLSv1.2"), "TLSv1_3": hs()})
    result = audit_tls(Endpoint("127.0.0.1", 443), prober, now=NOW)
    assert ids(result) == ["TLS-PROTOCOL-SSL"]
    assert result.findings[0].severity.value == "high"


def test_no_certificate_or_garbage_certificate(settings: TlsSettings) -> None:
    for der, reason in ((None, "the server sent no certificate"),
                        (b"garbage", "unreadable certificate")):
        prober = ScriptedProber(settings, {"main": hs(der=der), "TLSv1_3": hs(der=der)})
        result = audit_tls(Endpoint("127.0.0.1", 443), prober, now=NOW)
        [nc] = [n for n in result.not_checked if n.check == "Certificate"]
        assert reason in nc.reason


def test_local_inability_is_never_reported_as_refusal(settings: TlsSettings) -> None:
    prober = ScriptedProber(settings, {
        "main": hs(), "TLSv1_3": hs(),
        "TLSv1_2": LocalUnsupported("the local OpenSSL refused to offer it"),
    })
    result = audit_tls(Endpoint("127.0.0.1", 443), prober, now=NOW)
    assert ids(result) == []  # TLS 1.2 unknown: no "no modern protocol", no "no TLS 1.3"
    assert "TLS 1.2 support" in [n.check for n in result.not_checked]
