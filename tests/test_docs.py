"""The documentation must stay true: commands, links, numbers and exit codes."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import typer.main
from typer.core import TyperGroup

from config_audit import errors
from config_audit.cli import app
from config_audit.models import Area
from config_audit.rules import default_catalog

ROOT = Path(__file__).parent.parent
DOCS = [ROOT / "README.md", ROOT / "CLAUDE.md"]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def code_lines(markdown: str) -> list[str]:
    """Lines inside fenced code blocks (walked line by line: a regex can pair a
    closing fence with the next opening one and skip every other block)."""
    inside, lines = False, []
    for line in markdown.splitlines():
        if line.lstrip().startswith("```"):
            inside = not inside
        elif inside:
            lines.append(line)
    return lines


def test_code_lines_pairs_fences() -> None:
    assert code_lines("```bash\na\n```\nprose\n```\nb\n```\n") == ["a", "b"]


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_documented_commands_exist(doc: Path) -> None:
    group = typer.main.get_command(app)
    assert isinstance(group, TyperGroup)
    used = set(re.findall(r"(?:^|\$ |sudo |&& )config-audit ([a-z]+)",
                          "\n".join(code_lines(doc.read_text(encoding="utf-8"))), re.M))
    if doc.name == "README.md":
        assert used >= {"http", "tls", "all", "local", "tools", "rules", "config"}
    assert sorted(used - set(group.commands)) == []


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_documented_options_exist(doc: Path) -> None:
    """Every --option written next to a config-audit command is a real option of it."""
    group = typer.main.get_command(app)
    assert isinstance(group, TyperGroup)
    wrong = []
    for line in code_lines(doc.read_text(encoding="utf-8")):
        match = re.search(r"config-audit ([a-z]+)(.*)", line)
        if not match or match[1] not in group.commands:
            continue
        command = group.commands[match[1]]
        known = {opt for param in command.params for opt in param.opts}
        for option in re.findall(r"\s(--?[a-z][a-z-]*)", match[2].split("#")[0]):
            if option not in known:
                wrong.append(f"{match[1]} {option}")
    assert wrong == []


def test_relative_links_exist() -> None:
    targets = re.findall(r"\]\(((?!https?://|#|mailto:)[^)\s]+)\)", README)
    assert targets
    assert [t for t in targets if not (ROOT / t.split("#")[0]).exists()] == []


def test_anchor_links_point_to_headings() -> None:
    anchors = set(re.findall(r"\]\(#([a-z0-9-]+)\)", README))
    headings = {re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-")
                for h in re.findall(r"^#{2,3} (.+)$", README, re.M)}
    assert sorted(anchors - headings) == []


def test_rule_counts_match_the_catalog() -> None:
    catalog = default_catalog()
    counts = {a: len(catalog.by_area(a)) for a in Area}
    expected = (f"{len(catalog.rules)} rules ({counts[Area.HTTP]} HTTP, {counts[Area.TLS]} TLS, "
                f"{counts[Area.LOCAL]} local)")
    assert expected in README
    assert f"rules ({len(catalog.rules)})" in README  # the architecture tree


def test_exit_code_table_matches_the_code() -> None:
    documented = {int(c) for c in re.findall(r"^\| (\d+) \|", README, re.M)}
    in_code = {0, 1, 130} | {cls.exit_code for cls in vars(errors).values()
                             if isinstance(cls, type) and issubclass(cls, errors.ConfigAuditError)}
    assert documented == in_code


def test_rules_doc_exists_and_is_linked() -> None:
    assert (ROOT / "docs" / "rules.md").is_file()  # kept up to date by test_rules.py
    assert "(docs/rules.md)" in README
