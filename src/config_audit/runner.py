"""Orchestration: authorise, audit, assemble the report.

The order is the point: the authorisation gate runs before any client exists,
so a target outside the scope (without --authorized) fails with exit code 4
before a single packet is sent or a file is written.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from config_audit.config import Config
from config_audit.http.audit import audit_http
from config_audit.http.client import ReadOnlyHttpClient, parse_header
from config_audit.local.audit import audit_local
from config_audit.local.fs import LocalFS, RealFS
from config_audit.log import get_logger
from config_audit.models import Area, Report
from config_audit.target import Endpoint, authorize, parse_endpoint, parse_url
from config_audit.tls import nmap
from config_audit.tls.audit import audit_tls
from config_audit.tls.probe import TlsProber

log = get_logger(__name__)


@dataclass(frozen=True)
class NetworkOptions:
    authorized: bool = False  # --authorized: the operator vouches for the target
    headers: Mapping[str, str] = field(default_factory=dict)  # --header (HTTP only)
    engine: str | None = None  # --engine overrides tls.engine
    server_name: str | None = None  # --servername: SNI / name checked on the certificate


def now() -> datetime:
    return datetime.now(timezone.utc)


def run_http(url: str, cfg: Config, opts: NetworkOptions) -> Report:
    target = parse_url(url)
    auth = authorize(target.host, cfg.scope, authorized_flag=opts.authorized)
    report = Report(targets=[target.url], areas=[Area.HTTP], started=now(),
                    notes=[f"{auth.host}: {auth.reason}"])
    with ReadOnlyHttpClient(auth, cfg.http, extra_headers=opts.headers) as client:
        report.add(audit_http(target, client))
        log.debug("HTTP requests sent: %d", client.requests_made)
    report.finished = now()
    return report


def run_tls(text: str, cfg: Config, opts: NetworkOptions) -> Report:
    endpoint = parse_endpoint(text)
    report = Report(targets=[str(endpoint)], areas=[Area.TLS], started=now())
    _tls_into(report, endpoint, cfg, opts)
    report.finished = now()
    return report


def run_all(url: str, cfg: Config, opts: NetworkOptions) -> Report:
    """HTTP headers and TLS of the same host (TLS on the URL's port when it is
    https, else 443)."""
    target = parse_url(url)
    port = target.port if target.scheme == "https" else 443
    endpoint = Endpoint(target.host, port)
    report = run_http(url, cfg, opts)  # authorises the host first
    report.targets.append(str(endpoint))
    report.areas.append(Area.TLS)
    _tls_into(report, endpoint, cfg, opts, notes=False)
    report.finished = now()
    return report


def _tls_into(report: Report, endpoint: Endpoint, cfg: Config, opts: NetworkOptions, *,
              notes: bool = True) -> None:
    auth = authorize(endpoint.host, cfg.scope, authorized_flag=opts.authorized)
    if notes:
        report.notes.append(f"{auth.host}: {auth.reason}")
    engine = opts.engine or cfg.tls.engine
    nmap_path = nmap.resolve_engine(engine, cfg.tls.nmap_path)
    scanner = None
    if nmap_path:
        scanner = nmap.NmapScanner(auth, nmap_path, timeout=cfg.tls.nmap_timeout,
                                   runner=nmap.default_runner, server_name=opts.server_name)
    engine_note = f"nmap ({nmap_path}) + native certificate checks" if nmap_path else "native"
    report.notes.append(f"TLS engine: {engine_note}")
    prober = TlsProber(auth, cfg.tls, server_name=opts.server_name)
    report.add(audit_tls(endpoint, prober, nmap=scanner))
    log.debug("TLS handshakes: %d", prober.handshakes)


def run_local(cfg: Config, root: Path | None = None, fs: LocalFS | None = None) -> Report:
    settings = cfg.local if root is None else replace(cfg.local, root=root)
    filesystem = fs or RealFS(settings.root)
    report = Report(targets=[f"local:{filesystem.label}"], areas=[Area.LOCAL], started=now())
    euid = _euid()
    if euid is not None and euid != 0:
        report.notes.append(f"Not running as root (uid {euid}): files only root can read "
                            "are reported as not checked")
    report.add(audit_local(filesystem, settings))
    report.finished = now()
    return report


def _euid() -> int | None:
    return os.geteuid() if hasattr(os, "geteuid") else None  # None on Windows


def parse_headers(values: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for value in values:
        name, content = parse_header(value)
        headers[name] = content
    return headers

