"""A small, bundled list of known-vulnerable front-end library versions.

This is deliberately short and conservative. It is not a substitute for a full advisory
feed; it flags a handful of widely used libraries whose old versions have well-known holes.
Each entry: (library, highest affected version, severity, short note).
"""

from __future__ import annotations

import re

# (name, affected_below, severity, note). "affected_below" means versions < this are flagged.
LIBRARIES: list[tuple[str, str, str, str]] = [
    ("jquery", "3.5.0", "medium", "jQuery before 3.5.0 has cross-site scripting holes (CVE-2020-11022/11023)."),
    ("angular", "1.8.0", "medium", "AngularJS 1.x before 1.8.0 has several cross-site scripting holes; AngularJS is end-of-life."),
    ("bootstrap", "3.4.1", "medium", "Bootstrap before 3.4.1 / 4.3.1 has cross-site scripting holes (CVE-2019-8331)."),
    ("lodash", "4.17.21", "high", "lodash before 4.17.21 allows prototype pollution and command injection (CVE-2021-23337)."),
    ("moment", "2.29.4", "medium", "moment.js before 2.29.4 has a path-traversal and a slow-regex hole (CVE-2022-31129)."),
    ("handlebars", "4.7.7", "high", "Handlebars before 4.7.7 allows prototype pollution leading to code execution."),
    ("dompurify", "2.4.0", "high", "DOMPurify before 2.4.0 can be bypassed, re-enabling cross-site scripting."),
    ("vue", "2.6.11", "medium", "Vue 2 before 2.6.11 has a cross-site scripting hole in server-rendered output."),
    ("jquery.validate", "1.19.3", "medium", "jQuery Validation before 1.19.3 has a cross-site scripting hole (CVE-2021-21252)."),
]

# Matches names like jquery-3.4.1.min.js, bootstrap.4.1.0.js, lodash@4.17.11, vue.2.6.10.js
_VERSION = re.compile(r"[-.@/](\d+\.\d+(?:\.\d+)?)")


def _tokens(url: str, extra: str = "") -> str:
    return (url + " " + extra).lower()


def parse_version(text: str) -> tuple[int, ...] | None:
    hit = _VERSION.search(text)
    if not hit:
        return None
    return tuple(int(p) for p in hit.group(1).split("."))


def _below(found: tuple[int, ...], ceiling: str) -> bool:
    want = tuple(int(p) for p in ceiling.split("."))
    return found[: len(want)] < want


def identify(url: str, inline_hint: str = "") -> tuple[str, str, str, str, str] | None:
    """Return (name, version, affected_below, severity, note) if `url` names a vulnerable library."""
    tokens = _tokens(url, inline_hint)
    for name, ceiling, severity, note in LIBRARIES:
        stem = name.split(".")[0]
        if re.search(rf"(^|[^a-z]){re.escape(stem)}([^a-z]|$)", tokens) and name in tokens.replace("-", "").replace("_", "") + tokens:
            version = parse_version(tokens[tokens.index(stem):])
            if version and _below(version, ceiling):
                return name, ".".join(map(str, version)), ceiling, severity, note
    return None
