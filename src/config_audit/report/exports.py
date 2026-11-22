"""Machine-readable outputs.

* :func:`to_json` -> ``config-audit/report@1``: the full report, for scripts.
* :func:`to_pentest_report` -> ``pentest-report/findings@1``: the integration
  contract of pentest-report (``pentest-report import file.json``). It rejects
  unknown keys, so only its documented fields are written; ``source_id`` is
  stable for the same weakness on the same target, so importing a later audit
  never duplicates what was already imported.
"""

from __future__ import annotations

import json
from typing import Any

from config_audit.models import Area, Finding, Report
from config_audit.report.text import FIX_LANG, fenced, md_inline

JSON_SCHEMA = "config-audit/report@1"
PENTEST_REPORT_SCHEMA = "pentest-report/findings@1"
# Fields accepted by pentest-report's generic importer (anything else is an error there).
PENTEST_REPORT_FIELDS = frozenset({
    "schema", "title", "severity", "cvss", "status", "affected", "category", "cwe", "tags",
    "references", "source", "source_id", "description", "steps", "impact", "poc",
    "remediation", "notes"})
CATEGORIES = {Area.HTTP: "Security misconfiguration (HTTP headers)",
              Area.TLS: "Cryptographic failure (TLS)",
              Area.LOCAL: "Security misconfiguration (local system)"}


def finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id, "area": f.area.value, "severity": f.severity.value, "title": f.title,
        "target": f.target, "description": f.description, "evidence": f.evidence,
        "remediation": f.remediation, "fix": f.fix, "references": list(f.rule.references),
        "cwe": f.rule.cwe or None, "params": dict(f.params),
    }


def to_json(report: Report) -> str:
    counts = report.counts()
    worst = report.worst()
    data = {
        "schema": JSON_SCHEMA,
        "tool": {"name": "config-audit", "version": report.tool_version},
        "started": report.started.isoformat(),
        "finished": (report.finished or report.started).isoformat(),
        "targets": report.targets,
        "areas": [a.value for a in report.areas],
        "notes": report.notes,
        "summary": {"total": len(report.findings),
                    "by_severity": {s.value: n for s, n in counts.items()},
                    "worst": worst.value if worst else None},
        "findings": [finding_dict(f) for f in report.sorted_findings()],
        "not_checked": [{"area": n.area.value, "check": n.check, "target": n.target,
                         "reason": n.reason} for n in report.not_checked],
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def source_id(f: Finding) -> str:
    """Stable identity of a weakness: rule + target + the params that name it."""
    params = ",".join(f"{k}={v}" for k, v in sorted(f.params.items())
                      if k not in ("days", "date", "mode", "max_age"))  # values that drift
    return f"{f.id}|{f.target}" + (f"|{params}" if params else "")


def pentest_report_finding(f: Finding) -> dict[str, Any]:
    fixes = "\n\n".join(f"{kind}:\n\n{fenced(snippet, FIX_LANG.get(kind, ''))}"
                        for kind, snippet in f.fix.items())
    item: dict[str, Any] = {
        "title": f.title,
        "severity": f.severity.value,
        "affected": [f.target],
        "category": CATEGORIES[f.area],
        "tags": ["config-audit", f.area.value],
        "references": list(f.rule.references),
        "source": "config-audit",
        "source_id": source_id(f),
        # The contract's sections are Markdown that pentest-report renders as-is, so
        # text holding target-controlled values (cookie names, headers...) is escaped
        # here, by the producer. Titles are escaped by pentest-report itself.
        "description": md_inline(f.description),
        "remediation": md_inline(f.remediation) + (f"\n\n{fixes}" if fixes else ""),
        "notes": f"Detected by config-audit rule `{f.id}` (read-only check).",
    }
    if f.evidence:
        item["poc"] = fenced(f.evidence)
    if f.rule.cwe:
        item["cwe"] = f.rule.cwe
    assert set(item) <= PENTEST_REPORT_FIELDS  # the contract rejects unknown keys
    return item


def to_pentest_report(report: Report) -> str:
    data = {"schema": PENTEST_REPORT_SCHEMA,
            "findings": [pentest_report_finding(f) for f in report.sorted_findings()]}
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
