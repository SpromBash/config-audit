"""Optional TLS engine: nmap's ``ssl-enum-ciphers`` script (Kali / Parrot).

Why: the OpenSSL bundled with Python 3 cannot offer SSLv3, RC4, 3DES, DES or
EXPORT suites, so the native prober can only say "not checked" for them. nmap
carries its own TLS implementation and enumerates every suite the server
accepts. The trade-off: it sends many more handshakes (one per suite tried).

* The command is an argv list, never a shell. The host has already been
  validated by :func:`~config_audit.target.normalize_host` (letters, digits,
  dots, dashes, colons for IPv6: it can never start with "-" and be taken as
  an option).
* The scanner needs an :class:`Authorization`, like every network client here.
* The run has a timeout; ``subprocess.run`` kills nmap when it expires.
* nmap's XML is parsed as untrusted input (ElementTree: the expat parser does
  not fetch external entities) and validated.
* The runner is injectable: tests replace nmap with recorded output.

XML structure, taken from the script's source (``@xmloutput`` and the code
that builds it): one ``<table key="TLSv1.2">`` per protocol holding a
``<table key="ciphers">`` list of unkeyed ``<table>`` entries with ``name``,
``strength`` and optional ``kex_info`` elems; a top-level
``<elem key="least strength">``. Still to confirm against a real Kali run.
"""

from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field

from config_audit.errors import CheckError, ToolNotFoundError
from config_audit.log import get_logger
from config_audit.models import Finding
from config_audit.rules import Catalog
from config_audit.target import Authorization, Endpoint, is_ip

log = get_logger(__name__)

Runner = Callable[[list[str], float], "subprocess.CompletedProcess[str]"]

# nmap protocol keys -> the labels the rest of the tool uses
PROTOCOL_LABELS = {"SSLv3": "SSLv3", "TLSv1.0": "TLS 1.0", "TLSv1.1": "TLS 1.1",
                   "TLSv1.2": "TLS 1.2", "TLSv1.3": "TLS 1.3"}
# (family label, test on the IANA suite name, rule): same families as the native probes
FAMILIES: tuple[tuple[str, Callable[[str], bool], str], ...] = (
    ("RC4", lambda n: "_RC4_" in n, "TLS-WEAK-CIPHER"),
    ("3DES", lambda n: "3DES" in n, "TLS-WEAK-CIPHER"),
    ("single DES", lambda n: ("_DES_" in n or "_DES40_" in n) and "3DES" not in n,
     "TLS-WEAK-CIPHER"),
    ("EXPORT", lambda n: "EXPORT" in n, "TLS-WEAK-CIPHER"),
    ("NULL encryption", lambda n: n.endswith("_NULL_SHA") or n.endswith("_NULL_MD5")
     or "_WITH_NULL_" in n, "TLS-WEAK-CIPHER"),
    ("anonymous key exchange", lambda n: "_anon_" in n, "TLS-WEAK-CIPHER"),
    ("static RSA key exchange", lambda n: n.startswith(("TLS_RSA_WITH_", "SSL_RSA_WITH_")),
     "TLS-NO-FORWARD-SECRECY"),
)


@dataclass(frozen=True)
class NmapCipher:
    name: str  # IANA name, e.g. TLS_RSA_WITH_RC4_128_SHA
    strength: str  # nmap letter grade A-F
    kex_info: str = ""


@dataclass
class NmapTls:
    protocols: dict[str, list[NmapCipher]] = field(default_factory=dict)  # label -> suites
    least_strength: str | None = None
    warnings: list[str] = field(default_factory=list)
    unknown_protocols: list[str] = field(default_factory=list)


def find_nmap(configured: str | None) -> str | None:
    """Path of the nmap binary (the configured one, or the one in PATH)."""
    return shutil.which(configured or "nmap")


def resolve_engine(engine: str, configured: str | None) -> str | None:
    """nmap path to use, or None for the native engine. 'nmap' requires it."""
    if engine == "native":
        return None
    path = find_nmap(configured)
    if path is None and engine == "nmap":
        raise ToolNotFoundError(
            "tls.engine is nmap but nmap is not installed (Kali/Parrot: sudo apt install "
            "nmap), or set tls.nmap_path")
    if path is None:
        log.info("nmap not found: native TLS engine only (some legacy suites cannot be "
                 "checked; install nmap for a full enumeration)")
    return path


def default_runner(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


class NmapScanner:
    def __init__(self, auth: Authorization, nmap: str, *, timeout: float,
                 runner: Runner = default_runner, server_name: str | None = None) -> None:
        if not isinstance(auth, Authorization):
            raise TypeError("NmapScanner needs an Authorization from authorize()")
        self.host, self.nmap, self.timeout, self.runner = auth.host, nmap, timeout, runner
        name = server_name or auth.host
        self.server_name = None if is_ip(name) else name

    def command(self, endpoint: Endpoint) -> list[str]:
        if endpoint.host != self.host:
            raise ValueError(f"{endpoint} is not on the authorised host {self.host}")
        argv = [self.nmap, "-Pn", "-sT", "-p", str(endpoint.port),
                "--script", "ssl-enum-ciphers",
                "--script-timeout", f"{int(self.timeout)}s", "-oX", "-"]
        if self.server_name:
            argv += ["--script-args", f"tls.servername={self.server_name}"]
        if ":" in endpoint.host:
            argv.append("-6")
        return [*argv, endpoint.host]

    def scan(self, endpoint: Endpoint) -> NmapTls:
        argv = self.command(endpoint)
        log.info("Running: %s", " ".join(argv))
        try:
            done = self.runner(argv, self.timeout + 30)  # nmap's own timeout fires first
        except subprocess.TimeoutExpired:
            raise CheckError(f"nmap did not finish in {int(self.timeout) + 30}s "
                             "(tls.nmap_timeout)") from None
        except OSError as exc:
            raise CheckError(f"cannot run nmap: {exc}") from None
        if done.returncode != 0:
            last = (done.stderr or "").strip().splitlines()[-1:] or ["no error output"]
            raise CheckError(f"nmap exited with code {done.returncode}: {last[0]}")
        return parse(done.stdout, endpoint)


def parse(xml_text: str, endpoint: Endpoint) -> NmapTls:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise CheckError(f"unreadable nmap XML ({exc})") from None
    if root.tag != "nmaprun":
        raise CheckError("not an nmap XML report (no <nmaprun>)")
    port = root.find(f"./host/ports/port[@portid='{endpoint.port}']")
    if port is None:
        raise CheckError(f"nmap did not report port {endpoint.port}")
    state = port.find("state")
    state_name = state.get("state", "unknown") if state is not None else "unknown"
    if state_name != "open":
        raise CheckError(f"nmap reports port {endpoint.port} as {state_name}")
    script = port.find("script[@id='ssl-enum-ciphers']")
    if script is None:
        raise CheckError(f"nmap found no TLS service on port {endpoint.port}")

    result = NmapTls()
    for table in script.findall("table"):
        key = table.get("key", "")
        label = PROTOCOL_LABELS.get(key)
        if label is None:
            result.unknown_protocols.append(key)
            log.warning("Unknown protocol key in nmap output: %r (please report it)", key)
            continue
        ciphers = []
        for entry in table.findall("./table[@key='ciphers']/table"):
            elems = {e.get("key"): (e.text or "").strip() for e in entry.findall("elem")}
            if elems.get("name"):
                ciphers.append(NmapCipher(elems["name"], elems.get("strength") or "?",
                                          elems.get("kex_info") or ""))
        result.protocols[label] = ciphers
        result.warnings += [(w.text or "").strip()
                            for w in table.findall("./table[@key='warnings']/elem")]
    least = script.find("elem[@key='least strength']")
    result.least_strength = (least.text or "").strip() if least is not None else None
    return result


def analyze(scan: NmapTls, target: str, catalog: Catalog) -> list[Finding]:
    """Protocol and cipher findings from an nmap enumeration."""
    found: list[Finding] = []
    # A protocol is accepted when nmap lists at least one suite for it.
    accepted = {label for label, ciphers in scan.protocols.items() if ciphers}

    def suites(label: str) -> str:
        return ", ".join(c.name for c in scan.protocols[label][:5]) + \
            (" ..." if len(scan.protocols[label]) > 5 else "")

    if "SSLv3" in accepted:
        found.append(catalog.finding("TLS-PROTOCOL-SSL", target,
                                     f"nmap: SSLv3 accepted with {suites('SSLv3')}",
                                     protocol="SSLv3"))
    for label in ("TLS 1.0", "TLS 1.1"):
        if label in accepted:
            found.append(catalog.finding("TLS-PROTOCOL-LEGACY", target,
                                         f"nmap: {label} accepted with {suites(label)}",
                                         protocol=label))
    if not accepted & {"TLS 1.2", "TLS 1.3"}:
        found.append(catalog.finding("TLS-NO-MODERN-PROTOCOL", target,
                                     "nmap found no TLS 1.2 or TLS 1.3 cipher suites"))
    elif "TLS 1.3" not in accepted:
        found.append(catalog.finding("TLS-NO-TLS13", target,
                                     "nmap found no TLS 1.3 cipher suites"))

    weak: set[str] = set()  # a suite already reported as weak is not reported twice
    for family, matches, rule in FAMILIES:
        hits = [(label, c) for label, ciphers in scan.protocols.items() for c in ciphers
                if matches(c.name) and c.name not in weak]
        if rule == "TLS-WEAK-CIPHER":
            weak |= {c.name for _, c in hits}
        if not hits:
            continue
        names = list(dict.fromkeys(c.name for _, c in hits))
        lines = [f"{c.name} ({label}, grade {c.strength})" for label, c in hits]
        found.append(catalog.finding(
            rule, target, f"nmap: {family} suites accepted:\n" + "\n".join(lines),
            cipher=names[0] + (f" and {len(names) - 1} more" if len(names) > 1 else "")))
    return found
