"""Core data model: severities, rules, findings, 'not checked' entries and the report.

* A :class:`Rule` is the definition of a weakness (``data/rules.yaml``): what it
  is, why it matters, how to fix it. Severity belongs to the rule, so the
  severity policy lives in one reviewable place, never inside a check.
* A :class:`Finding` is a rule that matched on a concrete target, with evidence.
  Rules may have placeholders (``{protocol}``) filled by the finding's params.
* A :class:`NotChecked` entry records a check that could not run (unreachable
  port, file not readable without root...). It is reported as such: never as
  "passed".
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from config_audit import __version__


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is worse: critical 4 ... info 0."""
        return _RANKS[self]

    @classmethod
    def parse(cls, text: str) -> Severity:
        try:
            return cls(text.strip().lower())
        except ValueError:
            raise ValueError(
                f"'{text}' is not a severity: use {', '.join(s.value for s in cls)}"
            ) from None


_RANKS = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1,
          Severity.INFO: 0}


PLACEHOLDER_RE = re.compile(r"\{([a-z][a-z0-9_]*)\}")


def fill(text: str, params: Mapping[str, str]) -> str:
    """Replace ``{name}`` for the given params only.

    Not ``str.format``: fix snippets contain literal braces (``server { ... }``
    in nginx) that format() would choke on. Unknown ``{names}`` are left as they
    are; the catalog validator guarantees every placeholder is a declared param.
    """
    return PLACEHOLDER_RE.sub(lambda m: params.get(m[1], m[0]), text)


class Area(str, Enum):
    HTTP = "http"
    TLS = "tls"
    LOCAL = "local"


@dataclass(frozen=True)
class Rule:
    id: str  # "HTTP-HSTS-MISSING": area prefix + kebab-case name
    area: Area
    severity: Severity
    title: str  # may contain {placeholders} listed in params
    description: str  # why it matters
    remediation: str  # what to do
    fix: Mapping[str, str] = field(default_factory=dict)  # "nginx" -> snippet, "shell" -> ...
    references: tuple[str, ...] = ()
    cwe: str = ""
    params: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    rule: Rule
    target: str  # URL, host:port or file path
    evidence: str = ""  # what was observed (header value, cipher, file mode...)
    params: Mapping[str, str] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return self.rule.id

    @property
    def severity(self) -> Severity:
        return self.rule.severity

    @property
    def area(self) -> Area:
        return self.rule.area

    @property
    def title(self) -> str:
        return fill(self.rule.title, self.params)

    @property
    def description(self) -> str:
        return fill(self.rule.description, self.params)

    @property
    def remediation(self) -> str:
        return fill(self.rule.remediation, self.params)

    @property
    def fix(self) -> dict[str, str]:
        """Fix snippets with the concrete values: ``chmod 640 /etc/shadow``."""
        return {kind: fill(snippet, self.params) for kind, snippet in self.rule.fix.items()}


@dataclass(frozen=True)
class NotChecked:
    area: Area
    check: str  # short name: "TLS 1.0 support", "/etc/shadow permissions"
    target: str
    reason: str


@dataclass
class AuditResult:
    """What one auditor (http, tls, local) returns."""

    findings: list[Finding] = field(default_factory=list)
    not_checked: list[NotChecked] = field(default_factory=list)


@dataclass
class Report:
    targets: list[str]
    areas: list[Area]
    started: datetime
    finished: datetime | None = None
    findings: list[Finding] = field(default_factory=list)
    not_checked: list[NotChecked] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # authorisation, engine used...
    tool_version: str = __version__

    def add(self, result: AuditResult) -> None:
        self.findings += result.findings
        self.not_checked += result.not_checked

    def sorted_findings(self) -> list[Finding]:
        """Most severe first; then area, rule id, target and title: a fully
        deterministic order, so two runs of the same audit give the same report."""
        areas = list(Area)
        return sorted(self.findings, key=lambda f: (-f.severity.rank, areas.index(f.area),
                                                     f.id, f.target, f.title))

    def counts(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), key=lambda s: s.rank, default=None)
