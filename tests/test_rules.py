"""Rule catalog: strict validation, quality of the bundled rules, docs and CLI."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from config_audit.cli import app
from config_audit.errors import ConfigError
from config_audit.models import Area, Severity
from config_audit.rules import FIX_KINDS, default_catalog, load_catalog, rules_markdown

ROOT = Path(__file__).parent.parent
runner = CliRunner()

GOOD = """
rules:
- id: HTTP-EXAMPLE
  area: http
  severity: low
  title: Example in {header}
  description: >
    Folded
    text.
  remediation: Fix it.
  fix:
    nginx: |
      server {
          return 301 https://$host$request_uri;   # {header}
      }
  references: [https://example.com/doc]
  cwe: CWE-79
  params: [header]
"""


def rule_yaml(**changes: str) -> str:
    """GOOD with some lines replaced: key -> new 'key: value' line ('' deletes it)."""
    lines = GOOD.splitlines()
    for key, new in changes.items():
        lines = [new if line.lstrip().startswith(f"{key}:") and not line.startswith("    ")
                 else line for line in lines]
    return "\n".join(line for line in lines if line != "")


def test_valid_rule_is_loaded_and_cleaned() -> None:
    [rule] = load_catalog(GOOD, "t").rules
    assert (rule.id, rule.area, rule.severity) == ("HTTP-EXAMPLE", Area.HTTP, Severity.LOW)
    assert rule.description == "Folded text."  # folded YAML -> one clean paragraph
    assert rule.fix["nginx"].startswith("server {")  # literal braces are fine in snippets
    assert rule.params == ("header",)


@pytest.mark.parametrize(("changes", "message"), [
    ({"cwe": "  cwe: 79"}, "cwe must look like CWE-79"),
    ({"severity": "  severity: severe"}, "'severe' is not a severity"),
    ({"area": "  area: dns"}, "'dns' is not a valid Area"),
    ({"area": "  area: tls"}, "id must start with TLS- for area tls"),
    ({"- id": "- id: http-example"}, "id must look like HTTP-SOME-NAME"),
    ({"title": "  title: Example in {hdr}"}, r"title uses undeclared placeholder\(s\) \['hdr'\]"),
    ({"params": "  params: [header, unused]"}, r"param\(s\) \['unused'\] declared but never"),
    ({"params": "  params: [Header]"}, "invalid param name"),
    ({"references": "  references: [http://example.com]"}, "references must be https URLs"),
    ({"remediation": "  remediation: ''"}, "'remediation' must be a non-empty string"),
    ({"cwe": "  colour: red"}, r"Unknown key\(s\) in 't: rule HTTP-EXAMPLE': colour"),
])
def test_invalid_rules_are_rejected(changes: dict[str, str], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_catalog(rule_yaml(**changes), "t")


def test_invalid_fix_and_catalog_shapes() -> None:
    with pytest.raises(ConfigError, match=r"Unknown key\(s\) in 't: rule HTTP-EXAMPLE: fix'"):
        load_catalog(GOOD.replace("    nginx: |", "    iis: |"), "t")
    with pytest.raises(ConfigError, match="placeholder"):
        load_catalog(GOOD.replace("# {header}", "# {path}"), "t")  # checked in snippets too
    with pytest.raises(ConfigError, match="every 'fix' snippet must be a non-empty string"):
        load_catalog(GOOD.split("  fix:")[0] + "  fix:\n    nginx: ''\n", "t")
    with pytest.raises(ConfigError, match="'references' must be a list of non-empty strings"):
        load_catalog(GOOD.replace("references: [https://example.com/doc]",
                                  "references: https://example.com/doc"), "t")
    with pytest.raises(ConfigError, match="duplicated rule id HTTP-EXAMPLE"):
        load_catalog(GOOD + GOOD.split("rules:")[1], "t")
    with pytest.raises(ConfigError, match="'rules' must be a non-empty list"):
        load_catalog("rules: []", "t")
    with pytest.raises(ConfigError, match="rule #1 must be a mapping"):
        load_catalog("rules: [just text]", "t")
    no_fix = GOOD.split("  fix:")[0] + "  fix: [x]\n  references: [https://example.com]\n"
    with pytest.raises(ConfigError, match="'fix' must be a mapping"):
        load_catalog(no_fix, "t")


# --------------------------------------------------------------------------- #
# The bundled catalog
# --------------------------------------------------------------------------- #
def test_bundled_catalog_loads_with_rules_in_every_area() -> None:
    catalog = default_catalog()
    assert {a: len(catalog.by_area(a)) > 0 for a in Area} == dict.fromkeys(Area, True)
    assert catalog is default_catalog()  # cached: parsed and validated once


@pytest.mark.parametrize("rule", default_catalog().rules, ids=lambda r: r.id)
def test_bundled_rule_quality(rule: object) -> None:
    from config_audit.models import Rule
    assert isinstance(rule, Rule)
    assert rule.references, "every rule cites at least one source"
    assert rule.title[0].isupper() and not rule.title.endswith(".")
    assert rule.description.endswith(".") and rule.remediation.endswith(".")
    if rule.severity.rank >= Severity.MEDIUM.rank and rule.area is not Area.HTTP:
        # TLS and local fixes are always concrete commands or settings
        assert rule.fix, "medium+ TLS/local rules come with a fix snippet"
    assert set(rule.fix) <= set(FIX_KINDS)


def test_no_snippet_loses_a_comment_to_yaml() -> None:
    """In a plain YAML value, ' #' starts a comment and the rest is dropped silently:
    'certbot -d example.com   # or --apache' would lose its hint. Use a block (|)."""
    text = (ROOT / "src" / "config_audit" / "data" / "rules.yaml").read_text(encoding="utf-8")
    kinds = "|".join(FIX_KINDS)
    offenders = re.findall(rf"^    (?:{kinds}): [^|\"'\n].* #.*$", text, re.M)
    assert offenders == []
    fix = default_catalog().get("HTTP-COOKIE-NO-SECURE").fix["nginx"]
    assert fix == "proxy_cookie_flags ~ secure;   # nginx 1.19.3+, when proxying an application"


def test_docs_rules_md_is_up_to_date() -> None:
    """docs/rules.md must be regenerated when rules.yaml changes."""
    expected = rules_markdown(default_catalog())
    actual = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    assert actual == expected, "run: config-audit rules --markdown -o docs/rules.md"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def test_rules_command_lists_and_filters() -> None:
    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    assert lines[0].split() == ["ID", "SEVERITY", "TITLE"]
    assert len(lines) == 1 + len(default_catalog().rules)
    tls = runner.invoke(app, ["rules", "--area", "TLS"]).stdout
    assert "TLS-CERT-EXPIRED" in tls and "HTTP-" not in tls


def test_rules_show_explains_one_rule() -> None:
    result = runner.invoke(app, ["rules", "--show", "http-hsts-missing"])
    assert result.exit_code == 0
    out = result.stdout
    assert out.startswith("HTTP-HSTS-MISSING  [http, medium]  CWE-319\n")
    assert "  nginx:\n    add_header Strict-Transport-Security" in out
    assert "References:\n  https://cheatsheetseries.owasp.org/" in out


def test_rules_errors_exit_2() -> None:
    bad_area = runner.invoke(app, ["rules", "--area", "dns"])
    assert bad_area.exit_code == 2 and "Unknown area 'dns'" in bad_area.stderr
    missing = runner.invoke(app, ["rules", "--show", "HTTP-NOPE"])
    assert missing.exit_code == 2 and "No rule HTTP-NOPE" in missing.stderr


def test_rules_markdown_output_file_is_utf8(tmp_path: Path) -> None:
    out = tmp_path / "rules.md"
    result = runner.invoke(app, ["rules", "--markdown", "-o", str(out)])
    assert result.exit_code == 0 and "Rule catalog written to" in result.stderr
    assert out.read_bytes().decode("utf-8") == rules_markdown(default_catalog())
    assert "·".encode() in out.read_bytes()  # the middle dot survives as UTF-8


def test_rules_markdown_for_one_area() -> None:
    out = runner.invoke(app, ["rules", "--markdown", "-a", "local"]).stdout
    assert "## Local Linux (" in out and "## TLS" not in out
    assert "```bash\n# shell\nchown root:shadow {path}" in out  # placeholders shown as-is
