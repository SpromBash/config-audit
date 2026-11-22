"""The Markdown report: summary, every finding with evidence and a ready-to-paste fix,
and what could not be checked."""

from __future__ import annotations

from config_audit.models import Report, Severity
from config_audit.report.text import FIX_LANG, fenced, md_inline


def render(report: Report) -> str:
    out = ["# config-audit report", ""]
    finished = report.finished or report.started
    duration = (finished - report.started).total_seconds()
    out += ["| | |", "|---|---|",
            f"| Targets | {', '.join(md_inline(t) for t in report.targets)} |",
            f"| Areas | {', '.join(a.value for a in report.areas)} |",
            f"| Started | {report.started:%Y-%m-%d %H:%M:%S %Z} |",
            f"| Duration | {duration:.1f} s |",
            f"| Tool | config-audit {report.tool_version} |", ""]
    if report.notes:
        out += [*(f"- {md_inline(n)}" for n in report.notes), ""]

    counts = report.counts()
    out += ["## Summary", "", "| Severity | Findings |", "|---|---|"]
    out += [f"| {s.value} | {counts[s]} |" for s in Severity]
    worst = report.worst()
    out += ["", f"**{len(report.findings)} finding(s)**"
            + (f", worst severity **{worst.value}**." if worst else ": nothing to fix.")]
    if report.not_checked:
        out.append(f"{len(report.not_checked)} check(s) could not be performed "
                   "(see [Not checked](#not-checked)).")
    out.append("")

    findings = report.sorted_findings()
    if findings:
        out += ["## Findings", "", "| # | Severity | Rule | Target | Title |",
                "|---|---|---|---|---|"]
        out += [f"| {i} | {f.severity.value} | `{f.id}` | {md_inline(f.target)} | "
                f"{md_inline(f.title)} |" for i, f in enumerate(findings, 1)]
        out.append("")
    for i, f in enumerate(findings, 1):
        out += [f"### {i}. [{f.severity.value.upper()}] {md_inline(f.title)}", "",
                f"**Rule:** `{f.id}` · **Target:** {md_inline(f.target)}"
                + (f" · **{f.rule.cwe}**" if f.rule.cwe else ""), "",
                md_inline(f.description), ""]
        if f.evidence:
            out += ["**Evidence**", "", fenced(f.evidence), ""]
        out += [f"**How to fix:** {md_inline(f.remediation)}", ""]
        for kind, snippet in f.fix.items():
            out += [f"*{kind}:*", "", fenced(snippet, FIX_LANG.get(kind, "")), ""]
        if f.rule.references:
            out += ["**References:** " + " · ".join(f"<{u}>" for u in f.rule.references), ""]

    if report.not_checked:
        out += ["## Not checked", "",
                "These checks could not be performed. They are **not** passed: verify them "
                "another way or re-run with the missing access or tools.", "",
                "| Area | Check | Target | Reason |", "|---|---|---|---|"]
        out += [f"| {n.area.value} | {md_inline(n.check)} | {md_inline(n.target)} | "
                f"{md_inline(n.reason)} |" for n in report.not_checked]
        out.append("")

    out += ["---", "",
            "*Read-only configuration audit of systems the operator is authorised to test. "
            "config-audit reads and reports; it never modifies the audited system.*"]
    return "\n".join(out) + "\n"
