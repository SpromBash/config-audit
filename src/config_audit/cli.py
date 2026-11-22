"""Command-line interface.

Audit commands: http, tls, all (http + tls of one host), local. Helpers: tools,
rules, config. Every audit command prints a console summary, writes the report
files and applies --fail-on last (after the reports are on disk).

Every expected failure is a ``ConfigAuditError`` turned into a message and an
exit code by :func:`guard`; anything else is an unexpected error (exit 1).
"""

from __future__ import annotations

import ssl
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml

from config_audit import __version__
from config_audit.config import TLS_ENGINES, Config, load_config
from config_audit.errors import ConfigAuditError, ConfigError
from config_audit.log import add_file_handler, get_logger, setup_logging
from config_audit.models import Area, Report, Severity
from config_audit.report import console
from config_audit.report.writer import check_fail_on, parse_formats, write_reports
from config_audit.rules import Catalog, default_catalog, rules_markdown
from config_audit.runner import NetworkOptions, parse_headers, run_all, run_http, run_local, run_tls
from config_audit.tls import nmap
from config_audit.tls.probe import PROTOCOLS

log = get_logger(__name__)

ABOUT = (
    "Read-only security configuration audit: HTTP security headers, TLS and local Linux "
    "permissions, each finding with its severity and how to fix it. Use it only on systems "
    "you are authorised to audit; it never modifies anything."
)

app = typer.Typer(help=ABOUT, add_completion=False, no_args_is_help=True)

ConfigOpt = Annotated[
    Path | None,
    typer.Option("--config", "-c",
                 help="YAML config (default: ~/.config/config-audit/config.yaml)."),
]
VerboseOpt = Annotated[bool, typer.Option("--verbose", "-v", help="Debug output.")]


def _version(value: bool) -> None:
    if value:
        typer.echo(f"config-audit {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option(
        "--version", callback=_version, is_eager=True, help="Show version and exit.")] = False,
) -> None:
    """Read-only security configuration audit."""


AuthorizedOpt = Annotated[bool, typer.Option(
    "--authorized", help="I am authorised to audit this target (needed when it is not in "
                         "'scope' in the config).")]
FormatOpt = Annotated[str, typer.Option(
    "--format", "-f", help="Report files, comma-separated: md, json, pentest-report.")]
OutputOpt = Annotated[Path | None, typer.Option(
    "--output", "-o", help="Directory for the reports (default: output_dir in the config).")]
FailOnOpt = Annotated[str | None, typer.Option(
    "--fail-on", help="Exit with code 6 if any finding is at least this severe "
                      "(critical, high, medium, low, info). For scripts and CI.")]
HeaderOpt = Annotated[list[str] | None, typer.Option(
    "--header", "-H", help="Extra HTTP header, e.g. 'Cookie: session=...' (repeatable). "
                           "Values are masked in logs.")]
EngineOpt = Annotated[str | None, typer.Option(
    "--engine", help="TLS engine: auto, native or nmap (default: tls.engine).")]
ServerNameOpt = Annotated[str | None, typer.Option(
    "--servername", help="Host name for SNI and the certificate check (when the target is "
                         "an IP).")]


@dataclass(frozen=True)
class Outputs:
    formats: str
    output: Path | None
    fail_on: str | None


def audit_command(build: Callable[[Config], Report], config_path: Path | None,
                  outputs: Outputs, verbose: bool, secrets: tuple[str, ...] = ()) -> None:
    """Shared body of every audit command: config, logging, audit, reports, --fail-on."""
    def action() -> None:
        formats = parse_formats(outputs.formats)
        threshold = parse_severity(outputs.fail_on) if outputs.fail_on else None
        overrides = {"output_dir": str(outputs.output)} if outputs.output else None
        cfg = load_config(config_path, overrides=overrides)
        start_logging(cfg, verbose=verbose, secrets=secrets)
        report = build(cfg)
        for note in report.notes:
            log.info("%s", note)
        typer.echo(console.render(report))
        for path in write_reports(report, cfg.output_dir, formats):
            log.info("Report: %s", path)
        check_fail_on(report, threshold)
    guard(action, verbose=verbose)


def parse_severity(text: str) -> Severity:
    try:
        return Severity.parse(text)
    except ValueError as exc:
        raise ConfigError(f"--fail-on: {exc}") from None


@app.command("http")
def http_command(
    url: Annotated[str, typer.Argument(help="URL or host (a bare host means https://host/).")],
    authorized: AuthorizedOpt = False, header: HeaderOpt = None,
    formats: FormatOpt = "md,json", output: OutputOpt = None, fail_on: FailOnOpt = None,
    config_path: ConfigOpt = None, verbose: VerboseOpt = False,
) -> None:
    """Audit the HTTP security headers of a page (about 4 read-only requests)."""
    def build(cfg: Config) -> Report:
        return run_http(url, cfg, NetworkOptions(authorized=authorized, headers=headers))
    headers = _headers(header)
    audit_command(build, config_path, Outputs(formats, output, fail_on), verbose,
                  secrets=tuple(headers.values()))


@app.command("tls")
def tls_command(
    target: Annotated[str, typer.Argument(help="host, host:port, [IPv6]:port or https URL.")],
    authorized: AuthorizedOpt = False, engine: EngineOpt = None,
    servername: ServerNameOpt = None,
    formats: FormatOpt = "md,json", output: OutputOpt = None, fail_on: FailOnOpt = None,
    config_path: ConfigOpt = None, verbose: VerboseOpt = False,
) -> None:
    """Audit TLS: protocols, cipher suites and the certificate (handshakes only)."""
    def build(cfg: Config) -> Report:
        return run_tls(target, cfg, NetworkOptions(authorized=authorized,
                                                   engine=_engine(engine),
                                                   server_name=servername))
    audit_command(build, config_path, Outputs(formats, output, fail_on), verbose)


@app.command("all")
def all_command(
    url: Annotated[str, typer.Argument(help="URL or host: HTTP headers and TLS of that host.")],
    authorized: AuthorizedOpt = False, header: HeaderOpt = None, engine: EngineOpt = None,
    servername: ServerNameOpt = None,
    formats: FormatOpt = "md,json", output: OutputOpt = None, fail_on: FailOnOpt = None,
    config_path: ConfigOpt = None, verbose: VerboseOpt = False,
) -> None:
    """Audit the HTTP headers and the TLS configuration of the same host."""
    def build(cfg: Config) -> Report:
        return run_all(url, cfg, NetworkOptions(authorized=authorized, headers=headers,
                                                engine=_engine(engine),
                                                server_name=servername))
    headers = _headers(header)
    audit_command(build, config_path, Outputs(formats, output, fail_on), verbose,
                  secrets=tuple(headers.values()))


@app.command("local")
def local_command(
    root: Annotated[Path | None, typer.Option(
        "--root", help="Audit a mounted Linux filesystem instead of / (e.g. /mnt/disk).")
    ] = None,
    formats: FormatOpt = "md,json", output: OutputOpt = None, fail_on: FailOnOpt = None,
    config_path: ConfigOpt = None, verbose: VerboseOpt = False,
) -> None:
    """Audit local Linux permissions and configuration (read-only; run as root for all)."""
    def build(cfg: Config) -> Report:
        return run_local(cfg, root)
    audit_command(build, config_path, Outputs(formats, output, fail_on), verbose)


@app.command("tools")
def tools_command(config_path: ConfigOpt = None) -> None:
    """Show the TLS engines available and what the local OpenSSL can test."""
    def action() -> None:
        cfg = load_config(config_path)
        path = nmap.find_nmap(cfg.tls.nmap_path)
        typer.echo(f"nmap     {path or 'not found (Kali/Parrot: sudo apt install nmap)'}")
        typer.echo(f"OpenSSL  {ssl.OPENSSL_VERSION}")
        for label, _, flag in PROTOCOLS:
            ok = getattr(ssl, flag, False)
            typer.echo(f"  {label:8} {'can be tested natively' if ok else 'needs nmap'}")
        typer.echo(f"tls.engine: {cfg.tls.engine}")
    guard(action, verbose=False)


def _headers(values: list[str] | None) -> dict[str, str]:
    try:
        return parse_headers(values or [])
    except ConfigAuditError as exc:
        setup_logging("INFO")  # parsed before the audit configures logging
        log.error("%s", exc)
        raise typer.Exit(exc.exit_code) from None


def _engine(value: str | None) -> str | None:
    if value is None:
        return None
    engine = value.strip().lower()
    if engine not in TLS_ENGINES:
        raise ConfigError(f"--engine must be one of {', '.join(TLS_ENGINES)}")
    return engine


@app.command("config")
def show_config(config_path: ConfigOpt = None, verbose: VerboseOpt = False) -> None:
    """Show the effective configuration and where it was loaded from."""
    def action() -> None:
        cfg = load_config(config_path)
        typer.echo("# Loaded from: " + " <- ".join(cfg.origins))
        typer.echo(yaml.safe_dump(config_as_dict(cfg), sort_keys=False).rstrip())
    guard(action, verbose=verbose)


@app.command("rules")
def list_rules(
    area: Annotated[str | None, typer.Option(
        "--area", "-a", help="Only this area: http, tls or local.")] = None,
    show: Annotated[str | None, typer.Option(
        "--show", help="Full details of one rule (e.g. HTTP-HSTS-MISSING).")] = None,
    markdown: Annotated[bool, typer.Option(
        "--markdown", help="The whole catalog as Markdown (docs/rules.md).")] = False,
    output: Annotated[Path | None, typer.Option(
        "--output", "-o", help="With --markdown: write to this file (UTF-8).")] = None,
) -> None:
    """List the rules config-audit checks, with severity; --show explains one."""
    def action() -> None:
        catalog = default_catalog()
        areas = list(Area) if area is None else [parse_area(area)]
        if markdown:
            text = rules_markdown(catalog, areas)
            if output is None:
                typer.echo(text, nl=False)
            else:
                # Not "> file": on Windows the shell would re-encode it to the
                # console code page and corrupt non-ASCII characters.
                output.write_bytes(text.encode("utf-8"))
                log.info("Rule catalog written to %s", output)
            return
        if show:
            typer.echo(describe_rule(catalog, show.strip().upper()))
            return
        typer.echo(f"{'ID':34} {'SEVERITY':9} TITLE")
        for a in areas:
            for rule in catalog.by_area(a):
                typer.echo(f"{rule.id:34} {rule.severity.value:9} {rule.title}")
    guard(action, verbose=False)


def parse_area(text: str) -> Area:
    try:
        return Area(text.strip().lower())
    except ValueError:
        raise ConfigError(f"Unknown area '{text}': use http, tls or local") from None


def describe_rule(catalog: Catalog, rule_id: str) -> str:
    if rule_id not in catalog:
        raise ConfigError(f"No rule {rule_id} (list them with: config-audit rules)")
    r = catalog.get(rule_id)
    lines = [f"{r.id}  [{r.area.value}, {r.severity.value}]" + (f"  {r.cwe}" if r.cwe else ""),
             r.title, "", r.description, "", f"Fix: {r.remediation}"]
    for kind, snippet in r.fix.items():
        lines += ["", f"  {kind}:"] + [f"    {line}" for line in snippet.splitlines()]
    if r.references:
        lines += ["", "References:"] + [f"  {u}" for u in r.references]
    return "\n".join(lines)


def config_as_dict(cfg: Config) -> dict[str, Any]:
    return {
        "output_dir": str(cfg.output_dir),
        "log_level": cfg.log_level,
        "log_file": cfg.log_file,
        "scope": list(cfg.scope),
        "http": {"timeout": cfg.http.timeout, "max_requests": cfg.http.max_requests,
                 "max_body_kb": cfg.http.max_body_kb, "user_agent": cfg.http.user_agent},
        "tls": {"timeout": cfg.tls.timeout, "max_handshakes": cfg.tls.max_handshakes,
                "expiry_warning_days": cfg.tls.expiry_warning_days,
                "ca_file": str(cfg.tls.ca_file) if cfg.tls.ca_file else None,
                "engine": cfg.tls.engine, "nmap_path": cfg.tls.nmap_path,
                "nmap_timeout": cfg.tls.nmap_timeout},
        # root is a Linux path: as_posix() shows "/" (not "\") on Windows too
        "local": {"root": cfg.local.root.as_posix(), "scan_dirs": list(cfg.local.scan_dirs),
                  "max_walk_entries": cfg.local.max_walk_entries},
    }


# --------------------------------------------------------------------------- #
# Shared machinery
# --------------------------------------------------------------------------- #
def start_logging(cfg: Config, *, verbose: bool, secrets: tuple[str, ...] = ()) -> Path | None:
    """Console logging at the configured level, plus the log file if enabled."""
    setup_logging("DEBUG" if verbose else cfg.log_level, secrets)
    if not cfg.log_file:
        return None
    return add_file_handler(cfg.output_dir / "config-audit.log", secrets)


def guard(action: Callable[[], None], *, verbose: bool) -> None:
    """Run a command body, mapping expected errors to exit codes."""
    setup_logging("DEBUG" if verbose else "INFO")
    try:
        action()
    except typer.Exit:
        raise  # deliberate exit codes; typer.Exit IS an Exception, so re-raise it first
    except ConfigAuditError as exc:
        log.error("%s", exc)
        raise typer.Exit(exc.exit_code) from None
    except KeyboardInterrupt:
        log.error("Interrupted by user.")
        raise typer.Exit(130) from None
    except Exception as exc:
        log.debug("Unexpected error", exc_info=True)
        log.error("Unexpected error: %s: %s (re-run with -v for details)",
                  type(exc).__name__, exc)
        raise typer.Exit(1) from None
