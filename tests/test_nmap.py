"""The nmap TLS engine: command line, XML parsing, analysis and fallback.

nmap is never run: the runner is replaced by a function returning recorded
output (see tests/fixtures/nmap-tls-*.xml for their origin).
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from config_audit.config import TlsSettings, load_config
from config_audit.errors import CheckError, ToolNotFoundError
from config_audit.rules import default_catalog
from config_audit.target import Authorization, Endpoint
from config_audit.tls import nmap
from config_audit.tls.audit import audit_tls
from config_audit.tls.probe import TlsProber
from tests.conftest import FIXTURES
from tests.tlsutil import NOW, issue, tls_server

AUTH = Authorization("192.0.2.10", "test")
EP = Endpoint("192.0.2.10", 443)
C = default_catalog()


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def fake_runner(stdout: str = "", returncode: int = 0, stderr: str = "",
                calls: list[list[str]] | None = None) -> nmap.Runner:
    def run(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        if calls is not None:
            calls.append(argv)
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)
    return run


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #
def test_command_is_an_argv_list_without_shell() -> None:
    scanner = nmap.NmapScanner(AUTH, "/usr/bin/nmap", timeout=300)
    assert scanner.command(EP) == [
        "/usr/bin/nmap", "-Pn", "-sT", "-p", "443", "--script", "ssl-enum-ciphers",
        "--script-timeout", "300s", "-oX", "-", "192.0.2.10"]


def test_command_sends_sni_for_names_and_handles_ipv6() -> None:
    named = nmap.NmapScanner(Authorization("www.example.com", "t"), "nmap", timeout=60)
    argv = named.command(Endpoint("www.example.com", 8443))
    assert argv[-3:] == ["--script-args", "tls.servername=www.example.com", "www.example.com"]
    v6 = nmap.NmapScanner(Authorization("2001:db8::1", "t"), "nmap", timeout=60)
    assert v6.command(Endpoint("2001:db8::1", 443))[-2:] == ["-6", "2001:db8::1"]


def test_scanner_requires_authorization_and_stays_on_host() -> None:
    with pytest.raises(TypeError, match="needs an Authorization"):
        nmap.NmapScanner("192.0.2.10", "nmap", timeout=60)  # type: ignore[arg-type]  # on purpose
    calls: list[list[str]] = []
    scanner = nmap.NmapScanner(AUTH, "nmap", timeout=60, runner=fake_runner(calls=calls))
    with pytest.raises(ValueError, match="not on the authorised host"):
        scanner.scan(Endpoint("192.0.2.99", 443))
    assert calls == []  # nmap never started


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def test_parse_legacy_report() -> None:
    scan = nmap.parse(fixture("nmap-tls-legacy.xml"), EP)
    assert list(scan.protocols) == ["SSLv3", "TLS 1.0", "TLS 1.2"]
    assert scan.protocols["SSLv3"] == [nmap.NmapCipher("TLS_RSA_WITH_RC4_128_SHA", "C")]
    assert scan.protocols["TLS 1.0"][1] == nmap.NmapCipher(
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "C", "rsa 2048")
    assert scan.least_strength == "C"
    assert "64-bit block cipher 3DES vulnerable to SWEET32 attack" in scan.warnings


def test_parse_modern_report_without_compressors_in_tls13() -> None:
    scan = nmap.parse(fixture("nmap-tls-modern.xml"), Endpoint("192.0.2.10", 8443))
    assert list(scan.protocols) == ["TLS 1.2", "TLS 1.3"]
    assert len(scan.protocols["TLS 1.3"]) == 2 and scan.least_strength == "A"


@pytest.mark.parametrize(("text", "port", "message"), [
    (fixture("nmap-tls-closed.xml"), 443, "nmap reports port 443 as closed"),
    (fixture("nmap-tls-legacy.xml"), 8443, "nmap did not report port 8443"),
    ("<nmaprun><host><ports><port portid='443'><state state='open'/></port></ports></host>"
     "</nmaprun>", 443, "nmap found no TLS service on port 443"),
    ("<scan/>", 443, "not an nmap XML report"),
    ("<nmaprun><unclosed>", 443, "unreadable nmap XML"),
])
def test_parse_rejects(text: str, port: int, message: str) -> None:
    with pytest.raises(CheckError, match=message):
        nmap.parse(text, Endpoint("192.0.2.10", port))


def test_unknown_protocol_keys_are_kept_not_dropped() -> None:
    text = fixture("nmap-tls-modern.xml").replace('key="TLSv1.3"', 'key="TLSv1.4"')
    scan = nmap.parse(text, Endpoint("192.0.2.10", 8443))
    assert scan.unknown_protocols == ["TLSv1.4"] and list(scan.protocols) == ["TLS 1.2"]


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
def test_analyze_legacy() -> None:
    found = nmap.analyze(nmap.parse(fixture("nmap-tls-legacy.xml"), EP), "t:443", C)
    assert [(f.id, f.params) for f in found] == [
        ("TLS-PROTOCOL-SSL", {"protocol": "SSLv3"}),
        ("TLS-PROTOCOL-LEGACY", {"protocol": "TLS 1.0"}),
        ("TLS-NO-TLS13", {}),
        ("TLS-WEAK-CIPHER", {"cipher": "TLS_RSA_WITH_RC4_128_SHA"}),  # once, though in 2 protocols
        ("TLS-WEAK-CIPHER", {"cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}),
        # static RSA: RC4/3DES suites are not repeated here, they are already weak
        ("TLS-NO-FORWARD-SECRECY", {"cipher": "TLS_RSA_WITH_AES_128_GCM_SHA256"}),
    ]
    rc4 = found[3]
    assert rc4.evidence.splitlines() == ["nmap: RC4 suites accepted:",
                                         "TLS_RSA_WITH_RC4_128_SHA (SSLv3, grade C)",
                                         "TLS_RSA_WITH_RC4_128_SHA (TLS 1.0, grade C)"]


def test_analyze_modern_has_no_findings() -> None:
    scan = nmap.parse(fixture("nmap-tls-modern.xml"), Endpoint("192.0.2.10", 8443))
    assert nmap.analyze(scan, "t:8443", C) == []


@pytest.mark.parametrize(("name", "family"), [
    ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", "RC4"),  # first matching family wins
    ("TLS_RSA_WITH_DES_CBC_SHA", "single DES"),
    ("TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", "single DES"),
    ("TLS_RSA_WITH_NULL_SHA256", "NULL encryption"),
    ("TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "anonymous key exchange"),
    ("SSL_RSA_WITH_3DES_EDE_CBC_SHA", "3DES"),
])
def test_cipher_families(name: str, family: str) -> None:
    scan = nmap.NmapTls(protocols={"TLS 1.2": [nmap.NmapCipher(name, "F")]})
    weak = [f for f in nmap.analyze(scan, "t", C) if f.id == "TLS-WEAK-CIPHER"]
    assert len(weak) == 1 and weak[0].evidence.startswith(f"nmap: {family} suites accepted")


def test_many_suites_are_summarised_in_the_title() -> None:
    suites = [nmap.NmapCipher(f"TLS_RSA_WITH_AES_{n}_CBC_SHA", "A") for n in (128, 256)]
    scan = nmap.NmapTls(protocols={"TLS 1.2": suites, "TLS 1.3": [nmap.NmapCipher("X", "A")]})
    [f] = nmap.analyze(scan, "t", C)
    assert f.title.endswith("(TLS_RSA_WITH_AES_128_CBC_SHA and 1 more)")


def test_empty_protocol_tables_mean_not_accepted() -> None:
    scan = nmap.NmapTls(protocols={"TLS 1.0": [], "TLS 1.2": []})
    assert [f.id for f in nmap.analyze(scan, "t", C)] == ["TLS-NO-MODERN-PROTOCOL"]


# --------------------------------------------------------------------------- #
# Running and engine selection
# --------------------------------------------------------------------------- #
def test_scan_failures_are_check_errors() -> None:
    failing = nmap.NmapScanner(AUTH, "nmap", timeout=60, runner=fake_runner(
        returncode=1, stderr="Starting Nmap\nQUITTING! Failed to resolve"))
    with pytest.raises(CheckError, match="code 1: QUITTING! Failed to resolve"):
        failing.scan(EP)

    def slow(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(CheckError, match=r"did not finish in 90s \(tls.nmap_timeout\)"):
        nmap.NmapScanner(AUTH, "nmap", timeout=60, runner=slow).scan(EP)

    def missing(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(2, "No such file", argv[0])

    with pytest.raises(CheckError, match="cannot run nmap"):
        nmap.NmapScanner(AUTH, "nmap", timeout=60, runner=missing).scan(EP)


def test_resolve_engine(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert nmap.resolve_engine("native", None) is None
    assert nmap.resolve_engine("auto", None) is None  # falls back, logged
    with pytest.raises(ToolNotFoundError, match="sudo apt install nmap") as info:
        nmap.resolve_engine("nmap", None)
    assert info.value.exit_code == 3
    monkeypatch.setattr(shutil, "which",
                        lambda name: name if name.startswith("/") else f"/usr/bin/{name}")
    assert nmap.resolve_engine("auto", None) == "/usr/bin/nmap"
    assert nmap.resolve_engine("nmap", "/opt/nmap/bin/nmap") == "/opt/nmap/bin/nmap"
    assert nmap.resolve_engine("native", None) is None  # native never uses nmap


# --------------------------------------------------------------------------- #
# Inside the TLS audit (real local TLS server for the certificate part)
# --------------------------------------------------------------------------- #
@pytest.fixture()
def settings(tmp_path: Path) -> TlsSettings:
    return replace(load_config(search_user_config=False).tls, timeout=5)


def test_audit_uses_nmap_for_protocols_and_ciphers(tmp_path: Path,
                                                   settings: TlsSettings) -> None:
    cert = issue("localhost", names=("127.0.0.1",))  # self-signed: analysed natively
    cert_path, key_path = cert.write(tmp_path, "server")
    with tls_server(cert_path, key_path) as port:
        xml = fixture("nmap-tls-legacy.xml").replace('portid="443"', f'portid="{port}"')
        auth = Authorization("127.0.0.1", "test")
        scanner = nmap.NmapScanner(auth, "nmap", timeout=60, runner=fake_runner(xml))
        prober = TlsProber(auth, settings)
        result = audit_tls(Endpoint("127.0.0.1", port), prober, now=NOW, nmap=scanner)
    ids = [f.id for f in result.findings]
    assert ids[:6] == ["TLS-PROTOCOL-SSL", "TLS-PROTOCOL-LEGACY", "TLS-NO-TLS13",
                       "TLS-WEAK-CIPHER", "TLS-WEAK-CIPHER", "TLS-NO-FORWARD-SECRECY"]
    assert ids[6:] == ["TLS-CERT-SELF-SIGNED"]
    assert result.not_checked == []  # nmap covered what OpenSSL 3 cannot
    assert prober.handshakes == 2  # main + trust: no native protocol/cipher probes


def test_audit_falls_back_to_native_when_nmap_fails(tmp_path: Path,
                                                    settings: TlsSettings) -> None:
    cert = issue("localhost", names=("127.0.0.1",))
    cert_path, key_path = cert.write(tmp_path, "server")
    with tls_server(cert_path, key_path) as port:
        auth = Authorization("127.0.0.1", "test")
        scanner = nmap.NmapScanner(auth, "nmap", timeout=60,
                                   runner=fake_runner(returncode=1, stderr="boom"))
        result = audit_tls(Endpoint("127.0.0.1", port), TlsProber(auth, settings), now=NOW,
                           nmap=scanner)
    checks = [n.check for n in result.not_checked]
    assert checks[0] == "nmap ssl-enum-ciphers"
    assert "the native probes were used instead" in result.not_checked[0].reason
    assert "SSLv3 support" in checks  # the native engine ran, with its own limits


def test_unknown_protocols_reach_the_report(tmp_path: Path, settings: TlsSettings) -> None:
    cert = issue("localhost", names=("127.0.0.1",))
    cert_path, key_path = cert.write(tmp_path, "server")
    with tls_server(cert_path, key_path) as port:
        xml = fixture("nmap-tls-modern.xml").replace('portid="8443"', f'portid="{port}"') \
            .replace('key="TLSv1.3"', 'key="TLSv1.4"')
        auth = Authorization("127.0.0.1", "test")
        scanner = nmap.NmapScanner(auth, "nmap", timeout=60, runner=fake_runner(xml))
        result = audit_tls(Endpoint("127.0.0.1", port), TlsProber(auth, settings), now=NOW,
                           nmap=scanner)
    assert ("TLSv1.4 support", "unknown protocol name in nmap's output: not evaluated") in \
        [(n.check, n.reason) for n in result.not_checked]
