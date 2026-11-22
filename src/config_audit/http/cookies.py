"""Set-Cookie parsing for the audit (not a cookie jar: nothing is ever sent back).

Values are session tokens: :meth:`Cookie.masked` is what goes into evidence, so
a report never contains a usable session.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Names that usually carry a session or an authentication token. HttpOnly is only
# required for these: a preference cookie that scripts must read is not a flaw.
SESSION_NAME_RE = re.compile(
    r"(sess|sid$|^sid|token|auth|jwt|login|remember|^connect\.sid$|^jsessionid$|"
    r"^phpsessid$|^asp\.net_sessionid$|^laravel_session$|^ci_session$|^wordpress_logged_in)",
    re.I)


@dataclass(frozen=True)
class Cookie:
    name: str
    attributes: dict[str, str]  # lower-case attribute name -> value ("" for flags)
    raw: str

    @property
    def secure(self) -> bool:
        return "secure" in self.attributes

    @property
    def httponly(self) -> bool:
        return "httponly" in self.attributes

    @property
    def samesite(self) -> str | None:
        value = self.attributes.get("samesite")
        return value.lower() if value is not None else None

    @property
    def is_deletion(self) -> bool:
        """Max-Age<=0: the server is deleting the cookie, there is nothing to protect."""
        max_age = self.attributes.get("max-age", "").strip()
        return bool(re.fullmatch(r"-?\d+", max_age)) and int(max_age) <= 0

    @property
    def looks_like_session(self) -> bool:
        return bool(SESSION_NAME_RE.search(self.name))

    def masked(self) -> str:
        """The Set-Cookie line with the value replaced by ***."""
        attrs = "; ".join(f"{k}={v}" if v else k for k, v in self._original_attrs())
        return f"{self.name}=***" + (f"; {attrs}" if attrs else "")

    def _original_attrs(self) -> list[tuple[str, str]]:
        pairs = []
        for part in self.raw.split(";")[1:]:
            key, _, value = part.strip().partition("=")
            if key:
                pairs.append((key, value.strip()))
        return pairs


def parse_set_cookie(header: str) -> Cookie | None:
    """One Set-Cookie value -> Cookie, or None if it has no name=value pair."""
    first, *rest = header.split(";")
    name, sep, _ = first.partition("=")
    name = name.strip()
    if not sep or not name:
        return None
    attributes: dict[str, str] = {}
    for part in rest:
        key, _, value = part.strip().partition("=")
        key = key.strip().lower()
        if key and key not in attributes:  # first occurrence wins
            attributes[key] = value.strip()
    return Cookie(name, attributes, header.strip())
