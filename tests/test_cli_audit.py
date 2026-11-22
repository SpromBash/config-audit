"""Audit commands end to end through the CLI (HTTP mocked, TLS on 127.0.0.1)."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx
from typer.testing import CliRunner

from config_audit import runner as runner_module
from config_audit.cli import app
from config_audit.tls import nmap
from tests.conftest import FIXTURES, WriteConfig
from tests.fakefs import standard_system
from tests.test_headers import HARDENED
from tests.tlsutil import issue, tls_server

cli = CliRunner()
BARE = [("server", "nginx/1.18.0"), ("content-type", "text/html")]


@pytest.fixture()
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


@pytest.fixture()
def config(write_config: WriteConfig, tmp_path: Path) -> Path:
    return write_config(f"scope: [example.com]\noutput_dir: '{(tmp_path / 'out').as_posix()}'\n"
                        "log_file: true\n")


def invoke(*args: str) -> tuple[int, str, str]:
    result = cli.invoke(app, list(args))
    return result.exit_code, result.stdout, result.stderr


def hardened_site(mock: respx.MockRouter, host: str = "example.com") -> None:
    mock.get(f"http://{host}/").respond(301, headers={"Location": f"https://{host}/"})
    mock.get(f"https://{host}/").respond(200, headers=list(HARDENED))


# --------------------------------------------------------------------------- #
# The gate
# --------------------------------------------------------------------------- #
def test_out_of_scope_sends_nothing_and_writes_nothing(mock: respx.MockRouter, config: Path,
                                                       tmp_path: Path) -> None:
    route = mock.route()
    code, out, err = invoke("http", "https://other.example.net/", "-c", str(config))
    assert code == 4
    assert "'other.example.net' is not in your authorised scope" in err
    assert not route.called
    assert not (tmp_path / "out").exists() or not any((tmp_path / "out").glob("*.md"))
    code, _, _ = invoke("tls", "other.example.net:443", "-c", str(config))
    assert code == 4


def test_authorized_flag_opens_the_gate(mock: respx.MockRouter, config: Path) -> None:
    hardened_site(mock, "other.example.net")
    code, out, err = invoke("http", "other.example.net", "--authorized", "-c", str(config))
    assert code == 0, err
    assert "other.example.net: --authorized given by the user" in err


# --------------------------------------------------------------------------- #
# http
# --------------------------------------------------------------------------- #
def test_http_writes_reports_and_prints_a_summary(mock: respx.MockRouter, config: Path,
                                                  tmp_path: Path) -> None:
    mock.get("http://example.com/").respond(200, headers=BARE)
    mock.get("https://example.com/").respond(200, headers=BARE)
    code, out, err = invoke("http", "example.com", "-c", str(config), "-f",
                            "md,json,pentest-report")
    assert code == 0, err
    assert out.splitlines()[0].startswith("SEVERITY")
    assert "HTTP-CSP-MISSING" in out and "finding(s):" in out
    assert "example.com: in scope (example.com)" in err
    names = sorted(p.name.split("-2", 1)[1] for p in (tmp_path / "out").glob("config-audit-*"))
    assert [n.split(".", 1)[1] for n in names] == ["json", "md", "pentest-report.json"]
    data = json.loads(next((tmp_path / "out").glob("*[0-9].json")).read_text(encoding="utf-8"))
    assert data["targets"] == ["https://example.com/"] and data["summary"]["total"] > 5
    assert (tmp_path / "out" / "config-audit.log").is_file()


def test_fail_on_exits_6_after_writing_the_reports(mock: respx.MockRouter, config: Path,
                                                   tmp_path: Path) -> None:
    mock.get("http://example.com/").respond(200, headers=BARE)
    mock.get("https://example.com/").respond(200, headers=BARE)
    code, _, err = invoke("http", "example.com", "-c", str(config), "--fail-on", "medium")
    assert code == 6 and "at or above 'medium' (--fail-on)" in err
    assert any((tmp_path / "out").glob("*.md"))  # the evidence is on disk anyway
    hardened_site(mock)
    assert invoke("http", "example.com", "-c", str(config), "--fail-on", "low")[0] == 0


def test_header_is_sent_and_masked_in_the_log(mock: respx.MockRouter, config: Path,
                                              tmp_path: Path) -> None:
    hardened_site(mock)
    page = mock.get("https://example.com/")
    code, _, err = invoke("http", "example.com", "-c", str(config), "-v",
                          "-H", "Cookie: session=s3cr3t-cookie-value")
    assert code == 0, err
    assert page.calls[0].request.headers["cookie"] == "session=s3cr3t-cookie-value"
    log = (tmp_path / "out" / "config-audit.log").read_text(encoding="utf-8")
    assert "s3cr3t-cookie-value" not in log and "s3cr3t-cookie-value" not in err


@pytest.mark.parametrize(("args", "message"), [
    (["-f", "md,pdf"], "Unknown report format(s) pdf"),
    (["--fail-on", "severe"], "--fail-on: 'severe' is not a severity"),
    (["-H", "no colon here"], "Invalid header"),
])
def test_bad_options_exit_2_before_any_request(mock: respx.MockRouter, config: Path,
                                               args: list[str], message: str) -> None:
    route = mock.route()
    code, _, err = invoke("http", "example.com", "-c", str(config), *args)
    assert code == 2 and message in err
    assert not route.called


def test_unreachable_target_exits_5(mock: respx.MockRouter, config: Path) -> None:
    import httpx
    mock.route(host="example.com").mock(side_effect=httpx.ConnectError("refused"))
    code, _, err = invoke("http", "example.com", "-c", str(config))
    assert code == 5 and "Nothing to audit" in err


# --------------------------------------------------------------------------- #
# tls, all
# --------------------------------------------------------------------------- #
@pytest.fixture()
def tls_port(tmp_path: Path) -> Iterator[int]:
    cert = issue("localhost", names=("127.0.0.1",))  # self-signed
    cert_path, key_path = cert.write(tmp_path, "server")
    with tls_server(cert_path, key_path) as port:
        yield port


def test_tls_native(config: Path, tls_port: int) -> None:
    code, out, err = invoke("tls", f"127.0.0.1:{tls_port}", "--authorized", "--engine",
                            "native", "-c", str(config))
    assert code == 0, err
    assert "TLS-CERT-SELF-SIGNED" in out and "TLS engine: native" in err
    assert "Not checked" in out  # SSLv3/RC4... cannot be tested by this OpenSSL


def test_tls_engine_nmap_without_nmap_exits_3(config: Path, tls_port: int,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    code, _, err = invoke("tls", f"127.0.0.1:{tls_port}", "--authorized", "--engine", "nmap",
                          "-c", str(config))
    assert code == 3 and "sudo apt install nmap" in err
    assert invoke("tls", "127.0.0.1:1", "--authorized", "--engine", "fast",
                  "-c", str(config))[0] == 2


def test_tls_with_a_recorded_nmap(config: Path, tls_port: int,
                                  monkeypatch: pytest.MonkeyPatch) -> None:
    xml = (FIXTURES / "nmap-tls-legacy.xml").read_text(encoding="utf-8").replace(
        'portid="443"', f'portid="{tls_port}"')
    seen: list[list[str]] = []

    def fake_nmap(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, xml, "")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(nmap, "default_runner", fake_nmap)
    code, out, err = invoke("tls", f"127.0.0.1:{tls_port}", "--authorized", "-c", str(config))
    assert code == 0, err
    assert seen and seen[0][0] == "/usr/bin/nmap" and seen[0][-1] == "127.0.0.1"
    assert "TLS-PROTOCOL-SSL" in out and "TLS-WEAK-CIPHER" in out
    assert "TLS engine: nmap (/usr/bin/nmap)" in err


def test_all_audits_http_and_tls_of_one_host(mock: respx.MockRouter, config: Path,
                                             tls_port: int, tmp_path: Path) -> None:
    hardened_site(mock, "127.0.0.1")  # http://127.0.0.1/ and https://127.0.0.1/ (respx)
    mock.get(f"https://127.0.0.1:{tls_port}/").respond(200, headers=list(HARDENED))
    code, out, err = invoke("all", f"https://127.0.0.1:{tls_port}/", "--authorized",
                            "--engine", "native", "-c", str(config))
    assert code == 0, err
    assert "TLS-CERT-SELF-SIGNED" in out  # the real TLS server on that port
    data = json.loads(next((tmp_path / "out").glob("*[0-9].json")).read_text(encoding="utf-8"))
    assert data["areas"] == ["http", "tls"]
    assert data["targets"] == [f"https://127.0.0.1:{tls_port}/", f"127.0.0.1:{tls_port}"]


# --------------------------------------------------------------------------- #
# local, tools, config
# --------------------------------------------------------------------------- #
def test_local_uses_the_filesystem(config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fs = standard_system().chmod("/etc/shadow", 0o644)
    monkeypatch.setattr(runner_module, "RealFS", lambda root: fs)
    code, out, err = invoke("local", "-c", str(config), "--fail-on", "critical")
    assert code == 6
    assert "LOCAL-SHADOW-READABLE" in out


def test_local_refuses_windows_cleanly(config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from config_audit.local import fs as local_fs
    monkeypatch.setattr(local_fs, "_is_posix", lambda: False)
    code, _, err = invoke("local", "-c", str(config))
    assert code == 2 and "needs a Linux/Unix system" in err


def test_tools_and_config(config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    code, out, _ = invoke("tools", "-c", str(config))
    assert code == 0 and out.startswith("nmap     not found")
    assert "OpenSSL  OpenSSL" in out and "TLS 1.3  can be tested natively" in out
    code, out, _ = invoke("config", "-c", str(config))
    assert code == 0 and "tls:\n  timeout: 10.0" in out and "local:\n  root: /" in out
    assert "  scan_dirs:\n  - /etc\n" in out and "max_walk_entries: 500000" in out


def test_local_warns_when_not_root(config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner_module, "RealFS", lambda root: standard_system())
    monkeypatch.setattr(runner_module, "_euid", lambda: 1000)
    code, _, err = invoke("local", "-c", str(config))
    assert code == 0
    assert "Not running as root (uid 1000)" in err
