"""The rule catalog: load ``data/rules.yaml``, validate it strictly, create findings.

Rules are data: adding a check's wording, severity or fix snippet means editing
YAML, not code. The catalog is validated when loaded, so a broken rule (unknown
key, id with the wrong area prefix, a ``{placeholder}`` not declared in
``params``, a reference that is not a URL) fails at once, in a test, instead of
in the middle of an audit.

Checks create findings through :meth:`Catalog.finding`, which refuses unknown
rule ids and wrong params: a typo in a check is a bug caught by its tests.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from typing import Any

from config_audit.config import bundled_text, check_keys, parse_yaml
from config_audit.errors import ConfigError
from config_audit.models import PLACEHOLDER_RE, Area, Finding, Rule, Severity

RULE_KEYS = ("id", "area", "severity", "title", "description", "remediation", "fix",
             "references", "cwe", "params")
FIX_KINDS = ("nginx", "apache", "shell", "sshd_config", "sudoers")
_ID_RE = re.compile(r"^(HTTP|TLS|LOCAL)-[A-Z0-9]+(-[A-Z0-9]+)*$")
_PARAM_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
_URL_RE = re.compile(r"^https://\S+$")


class Catalog:
    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = tuple(rules)
        self._by_id = {r.id: r for r in self.rules}

    def get(self, rule_id: str) -> Rule:
        try:
            return self._by_id[rule_id]
        except KeyError:
            raise KeyError(f"Unknown rule id '{rule_id}'") from None

    def __contains__(self, rule_id: object) -> bool:
        return rule_id in self._by_id

    def by_area(self, area: Area) -> list[Rule]:
        return [r for r in self.rules if r.area is area]

    def finding(self, rule_id: str, target: str, evidence: str = "", **params: str) -> Finding:
        """A finding for ``rule_id``; ``params`` must match the rule's exactly."""
        rule = self.get(rule_id)
        if set(params) != set(rule.params):
            raise ValueError(f"{rule_id} takes params {sorted(rule.params)}, "
                             f"got {sorted(params)}")
        return Finding(rule=rule, target=target, evidence=evidence.strip(),
                       params={k: str(v) for k, v in params.items()})


@lru_cache(maxsize=1)
def default_catalog() -> Catalog:
    """The bundled catalog (loaded and validated once per process)."""
    return load_catalog(bundled_text("rules.yaml"), "rules.yaml")


def load_catalog(text: str, origin: str) -> Catalog:
    raw = parse_yaml(text, origin)
    check_keys(raw, ("rules",), origin)
    items = raw.get("rules")
    if not isinstance(items, list) or not items:
        raise ConfigError(f"{origin}: 'rules' must be a non-empty list")
    rules = [_rule(item, i, origin) for i, item in enumerate(items)]
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise ConfigError(f"{origin}: duplicated rule id {rule.id}")
        seen.add(rule.id)
    return Catalog(tuple(rules))


def _rule(item: Any, index: int, origin: str) -> Rule:
    if not isinstance(item, dict):
        raise ConfigError(f"{origin}: rule #{index + 1} must be a mapping")
    rid = item.get("id")
    where = f"{origin}: rule {rid}" if isinstance(rid, str) else f"{origin}: rule #{index + 1}"
    check_keys(item, RULE_KEYS, where)
    for key in ("id", "area", "severity", "title", "description", "remediation"):
        if not isinstance(item.get(key), str) or not item[key].strip():
            raise ConfigError(f"{where}: '{key}' must be a non-empty string")

    rule_id = item["id"].strip()
    if not _ID_RE.match(rule_id):
        raise ConfigError(f"{where}: id must look like HTTP-SOME-NAME (upper case, dashes)")
    try:
        area = Area(item["area"].strip())
        severity = Severity.parse(item["severity"])
    except ValueError as exc:
        raise ConfigError(f"{where}: {exc}") from None
    if not rule_id.startswith(area.value.upper() + "-"):
        raise ConfigError(f"{where}: id must start with {area.value.upper()}- for area "
                          f"{area.value}")

    params = tuple(_strings(item, "params", where))
    bad = [p for p in params if not _PARAM_RE.match(p)]
    if bad:
        raise ConfigError(f"{where}: invalid param name(s) {bad}")
    title, description = _text(item["title"]), _text(item["description"])
    remediation = _text(item["remediation"])

    fix = item.get("fix") or {}
    if not isinstance(fix, dict):
        raise ConfigError(f"{where}: 'fix' must be a mapping of {', '.join(FIX_KINDS)}")
    check_keys(fix, FIX_KINDS, f"{where}: fix")
    if not all(isinstance(v, str) and v.strip() for v in fix.values()):
        raise ConfigError(f"{where}: every 'fix' snippet must be a non-empty string")
    fix = {str(k): v.strip("\n") for k, v in fix.items()}

    texts = {"title": title, "description": description, "remediation": remediation,
             **{f"fix.{k}": v for k, v in fix.items()}}
    for key, text in texts.items():
        undeclared = set(PLACEHOLDER_RE.findall(text)) - set(params)
        if undeclared:
            raise ConfigError(f"{where}: {key} uses undeclared placeholder(s) "
                              f"{sorted(undeclared)}; declare them in 'params'")
    unused = set(params) - {p for t in texts.values() for p in PLACEHOLDER_RE.findall(t)}
    if unused:
        raise ConfigError(f"{where}: param(s) {sorted(unused)} declared but never used")

    references = tuple(_strings(item, "references", where))
    not_urls = [r for r in references if not _URL_RE.match(r)]
    if not_urls:
        raise ConfigError(f"{where}: references must be https URLs: {not_urls}")
    cwe = item.get("cwe") or ""
    if cwe and (not isinstance(cwe, str) or not _CWE_RE.match(cwe)):
        raise ConfigError(f"{where}: cwe must look like CWE-79")

    return Rule(id=rule_id, area=area, severity=severity, title=title,
                description=description, remediation=remediation, fix=fix,
                references=references, cwe=cwe, params=params)


def _text(value: str) -> str:
    """Folded YAML text -> one clean paragraph per blank-line-separated block."""
    return "\n\n".join(" ".join(block.split()) for block in value.strip().split("\n\n"))


def _strings(item: dict[str, Any], key: str, where: str) -> list[str]:
    value = item.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(f"{where}: '{key}' must be a list of non-empty strings")
    return [v.strip() for v in value]


def rules_markdown(catalog: Catalog, areas: Iterable[Area] = tuple(Area)) -> str:
    """The catalog as Markdown (docs/rules.md is generated with this)."""
    titles = {Area.HTTP: "HTTP security headers", Area.TLS: "TLS", Area.LOCAL: "Local Linux"}
    out = ["# Rule catalog", "",
           "Generated from `src/config_audit/data/rules.yaml` with "
           "`config-audit rules --markdown -o docs/rules.md`. Do not edit by hand.", ""]
    for area in areas:
        rules = catalog.by_area(area)
        out += [f"## {titles[area]} ({len(rules)} rules)", "", "| ID | Severity | Title |",
                "|---|---|---|"]
        out += [f"| [`{r.id}`](#{r.id.lower()}) | {r.severity.value} | {r.title} |"
                for r in rules]
        out.append("")
        for r in rules:
            out += [f"### {r.id}", "", f"**{r.title}** · {r.severity.value}"
                    + (f" · {r.cwe}" if r.cwe else ""), "", r.description, "",
                    f"**Fix:** {r.remediation}", ""]
            for kind, snippet in r.fix.items():
                lang = {"shell": "bash", "sshd_config": "text", "sudoers": "text"}.get(kind,
                                                                                     kind)
                out += [f"```{lang}", f"# {kind}", snippet, "```", ""]
            if r.references:
                out += ["References: " + " · ".join(f"<{u}>" for u in r.references), ""]
    return "\n".join(out).rstrip() + "\n"
