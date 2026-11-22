"""Content Security Policy: parse a policy and find the weaknesses that matter.

The analysis follows how browsers actually evaluate CSP (CSP Level 3), to avoid
false positives:

* Scripts are governed by ``script-src``, falling back to ``default-src``.
* ``'unsafe-inline'`` is ignored by modern browsers when the same list has a
  nonce, a hash or ``'strict-dynamic'``: then it is a compatibility fallback for
  old browsers, not a weakness.
* With ``'strict-dynamic'`` (plus a nonce/hash), host and scheme allow-lists are
  ignored too, so ``https:`` there is not reported as a wildcard.
* ``base-uri`` and ``frame-ancestors`` do NOT fall back to ``default-src``.
* Several policies (several headers) are ALL enforced: something is allowed
  only if every policy allows it. :func:`analyze` therefore reports a weakness
  only when every policy has it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser

SCRIPT_WILDCARDS = ("*", "http:", "https:", "data:", "blob:")
OBJECT_WILDCARDS = ("*", "http:", "https:", "data:", "blob:")
_NONCE_OR_HASH = re.compile(r"^'(nonce-|sha256-|sha384-|sha512-)", re.I)
_DIRECTIVE_NAME = re.compile(r"^[a-z-]+$")


@dataclass(frozen=True)
class Policy:
    directives: dict[str, tuple[str, ...]]  # name -> sources (keywords keep their quotes)
    raw: str

    def sources(self, name: str) -> tuple[str, ...] | None:
        """Sources of a directive, or None if the directive is absent."""
        return self.directives.get(name)

    def script_sources(self) -> tuple[tuple[str, ...] | None, str]:
        """(sources, directive that provided them): script-src, else default-src."""
        if "script-src" in self.directives:
            return self.directives["script-src"], "script-src"
        if "default-src" in self.directives:
            return self.directives["default-src"], "default-src"
        return None, "script-src"


@dataclass(frozen=True)
class Weakness:
    rule_id: str
    params: tuple[tuple[str, str], ...] = ()

    def kwargs(self) -> dict[str, str]:
        return dict(self.params)


def parse(header: str) -> Policy:
    """Parse one serialized policy. Directive names are case-insensitive; the
    first occurrence of a repeated directive wins (as in browsers)."""
    directives: dict[str, tuple[str, ...]] = {}
    for part in header.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if not _DIRECTIVE_NAME.match(name) or name in directives:
            continue
        directives[name] = tuple(_normalize_source(t) for t in tokens[1:])
    return Policy(directives, header.strip())


def parse_all(headers: list[str]) -> list[Policy]:
    """Every policy in a list of header values (a value may hold several, comma-separated)."""
    return [parse(p) for value in headers for p in value.split(",") if p.strip()]


def _normalize_source(token: str) -> str:
    # Keywords ('self', 'unsafe-inline'), schemes and hosts are case-insensitive;
    # nonces and hashes are base64 and must keep their case.
    return token if _NONCE_OR_HASH.match(token) else token.lower()


def weaknesses(policy: Policy) -> set[Weakness]:
    found: set[Weakness] = set()
    scripts, directive = policy.script_sources()
    if scripts is None:
        found.add(Weakness("HTTP-CSP-WILDCARD", (("source", "no script-src or default-src"),
                                                 ("directive", "script-src"))))
    else:
        has_nonce_or_hash = any(_NONCE_OR_HASH.match(s) for s in scripts)
        strict_dynamic = "'strict-dynamic'" in scripts
        modern_override = has_nonce_or_hash or strict_dynamic
        if "'unsafe-inline'" in scripts and not modern_override:
            found.add(Weakness("HTTP-CSP-UNSAFE-INLINE", (("directive", directive),)))
        if "'unsafe-eval'" in scripts:
            found.add(Weakness("HTTP-CSP-UNSAFE-EVAL", (("directive", directive),)))
        if not (strict_dynamic and has_nonce_or_hash):
            for source in scripts:
                if source in SCRIPT_WILDCARDS:
                    found.add(Weakness("HTTP-CSP-WILDCARD", (("source", source),
                                                             ("directive", directive))))
    objects = policy.sources("object-src")
    if objects is None:
        objects = policy.sources("default-src")
    if objects is None or any(s in OBJECT_WILDCARDS for s in objects):
        found.add(Weakness("HTTP-CSP-NO-OBJECT-SRC"))
    if policy.sources("base-uri") is None:
        found.add(Weakness("HTTP-CSP-NO-BASE-URI"))
    return found


def analyze(policies: list[Policy]) -> list[Weakness]:
    """Weaknesses present in EVERY policy (all policies are enforced together),
    in a stable order."""
    if not policies:
        return []
    common = set.intersection(*(weaknesses(p) for p in policies))
    return sorted(common, key=lambda w: (w.rule_id, w.params))


def frame_ancestors_protects(policies: list[Policy]) -> bool:
    """True if some enforced policy restricts framing (frame-ancestors without *)."""
    for policy in policies:
        sources = policy.sources("frame-ancestors")
        if sources is not None and not any(s in ("*", "http:", "https:") for s in sources):
            return True
    return False


class _MetaCspParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.policies: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "meta":
            return
        values = {k.lower(): (v or "") for k, v in attrs}
        if values.get("http-equiv", "").strip().lower() == "content-security-policy" \
                and values.get("content", "").strip():
            self.policies.append(values["content"])


def meta_policies(html: str) -> list[str]:
    """CSP declared in <meta http-equiv="Content-Security-Policy"> tags.

    Browsers enforce them, except frame-ancestors, report-uri and sandbox, which
    only work as headers (so a meta policy never protects against clickjacking).
    """
    parser = _MetaCspParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # malformed HTML from the target must not break the audit
        pass
    return parser.policies
