"""CSP parsing and analysis, including the cases that must NOT be reported."""

from __future__ import annotations

import pytest

from config_audit.http import csp

STRICT = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"


def ids(policy: str) -> list[str]:
    return [w.rule_id for w in csp.analyze(csp.parse_all([policy]))]


def test_parse_lowercases_keywords_but_keeps_nonces() -> None:
    policy = csp.parse("Script-Src 'SELF' 'nonce-AbC123' HTTPS://CDN.Example.com; "
                       "script-src *; ;object-src 'none'")
    assert policy.directives == {"script-src": ("'self'", "'nonce-AbC123'",
                                                "https://cdn.example.com"),
                                 "object-src": ("'none'",)}  # repeated directive: first wins


def test_strict_policy_has_no_weaknesses() -> None:
    assert ids(STRICT) == []


@pytest.mark.parametrize(("policy", "expected"), [
    ("default-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'",
     ["HTTP-CSP-UNSAFE-INLINE"]),
    ("script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'",
     ["HTTP-CSP-UNSAFE-EVAL"]),
    ("script-src https:; object-src 'none'; base-uri 'none'", ["HTTP-CSP-WILDCARD"]),
    ("img-src *; base-uri 'none'", ["HTTP-CSP-NO-OBJECT-SRC", "HTTP-CSP-WILDCARD"]),
    ("default-src 'self'", ["HTTP-CSP-NO-BASE-URI"]),
    ("default-src *; base-uri 'none'", ["HTTP-CSP-NO-OBJECT-SRC", "HTTP-CSP-WILDCARD"]),
])
def test_weaknesses(policy: str, expected: list[str]) -> None:
    assert ids(policy) == expected


def test_finding_params_name_the_directive_and_source() -> None:
    [w] = csp.analyze([csp.parse("script-src data: 'self'; object-src 'none'; base-uri 'none'")])
    assert w.kwargs() == {"source": "data:", "directive": "script-src"}
    [w] = csp.analyze([csp.parse("object-src 'none'; base-uri 'none'")])
    assert w.kwargs() == {"source": "no script-src or default-src", "directive": "script-src"}


@pytest.mark.parametrize("policy", [
    # with a nonce, a hash or 'strict-dynamic', 'unsafe-inline' is ignored by browsers
    "script-src 'self' 'unsafe-inline' 'nonce-r4nd0m'; object-src 'none'; base-uri 'none'",
    "script-src 'unsafe-inline' 'sha256-AbCd='; object-src 'none'; base-uri 'none'",
    "script-src 'strict-dynamic' 'unsafe-inline'; object-src 'none'; base-uri 'none'",
    # with 'strict-dynamic' + nonce, allow-lists (https:) are ignored too
    "script-src 'strict-dynamic' 'nonce-x' https: 'unsafe-inline'; object-src 'none'; "
    "base-uri 'none'",
    # object-src falls back to a restrictive default-src
    "default-src 'none'; script-src 'self'; base-uri 'none'",
])
def test_modern_policies_are_not_false_positives(policy: str) -> None:
    assert ids(policy) == []


def test_several_policies_report_only_what_all_of_them_allow() -> None:
    weak = "default-src * 'unsafe-inline'"
    assert {w.rule_id for w in csp.analyze(csp.parse_all([weak, STRICT]))} == set()
    both = csp.parse_all(["default-src 'self'", "script-src 'self'; object-src 'none'"])
    assert [w.rule_id for w in csp.analyze(both)] == ["HTTP-CSP-NO-BASE-URI"]
    assert len(csp.parse_all(["a-src 'self', b-src 'none'"])) == 2  # comma = two policies
    assert csp.analyze([]) == []


@pytest.mark.parametrize(("policy", "protects"), [
    ("frame-ancestors 'self'", True),
    ("frame-ancestors 'none'", True),
    ("frame-ancestors https://partner.example.com", True),
    ("frame-ancestors *", False),
    ("frame-ancestors https:", False),
    ("default-src 'none'", False),  # frame-ancestors does not fall back to default-src
])
def test_frame_ancestors(policy: str, protects: bool) -> None:
    assert csp.frame_ancestors_protects([csp.parse(policy)]) is protects


def test_meta_policies() -> None:
    html = ('<html><head><META HTTP-EQUIV="Content-Security-Policy" '
            "content=\"default-src 'self'\"><meta http-equiv=refresh content=5>"
            '<meta http-equiv="content-security-policy" content="  "></head>')
    assert csp.meta_policies(html) == ["default-src 'self'"]
    assert csp.meta_policies("<meta http-equiv='Content-Security-Policy' content=\"x") == []
