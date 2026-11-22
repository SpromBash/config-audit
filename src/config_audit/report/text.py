"""Markdown helpers for text that came from the target (untrusted).

Header values, cookie names and certificate fields are chosen by the audited
server. In a report they must stay text: a cookie named ``a|b`` must not break
a table, ``<script>`` must not become HTML, and a value with backticks must not
close the code block it is shown in.
"""

from __future__ import annotations

import re

_INLINE = str.maketrans({
    "\\": "\\\\", "`": "\\`", "*": "\\*", "_": "\\_", "[": "\\[", "]": "\\]",
    "<": "&lt;", ">": "&gt;", "|": "\\|", "#": "\\#", "\n": " ", "\r": " ",
})
_BACKTICKS = re.compile(r"`+")


def md_inline(text: str) -> str:
    """Escape text for a Markdown paragraph, heading or table cell."""
    return text.translate(_INLINE)


def fenced(text: str, lang: str = "") -> str:
    """A fenced code block whose fence is longer than any backtick run inside,
    so the content can never close it."""
    longest = max((len(m) for m in _BACKTICKS.findall(text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{text.rstrip()}\n{fence}"


FIX_LANG = {"nginx": "nginx", "apache": "apache", "shell": "bash", "sshd_config": "text",
            "sudoers": "text"}
