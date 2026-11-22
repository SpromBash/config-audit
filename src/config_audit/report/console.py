"""The console summary: a compact table, the counts and what was not checked.

Plain text (no colours): it is also what ends up in CI logs and pasted notes.
"""

from __future__ import annotations

from config_audit.models import Report, Severity


def _cut(text: str, width: int) -> str:
    text = " ".join(text.split())
    # ASCII "..." (not "…"): on Windows a piped stdout uses the console code page
    return text if len(text) <= width else text[: width - 3] + "..."


def render(report: Report) -> str:
    lines = []
    findings = report.sorted_findings()
    if findings:
        lines.append(f"{'SEVERITY':9} {'RULE':34} {'TARGET':28} TITLE")
        for f in findings:
            lines.append(f"{f.severity.value:9} {f.id:34} {_cut(f.target, 28):28} "
                         f"{_cut(f.title, 70)}")
        lines.append("")
    counts = report.counts()
    summary = ", ".join(f"{counts[s]} {s.value}" for s in Severity if counts[s])
    lines.append(f"{len(findings)} finding(s)" + (f": {summary}" if summary else
                                                  ": nothing to fix"))
    if report.not_checked:
        lines += ["", f"Not checked ({len(report.not_checked)}):"]
        lines += [f"  - [{n.area.value}] {n.check}: {_cut(n.reason, 100)}"
                  for n in report.not_checked]
    return "\n".join(lines)
