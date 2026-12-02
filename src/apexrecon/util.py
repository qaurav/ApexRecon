from __future__ import annotations

import re
from pathlib import Path

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalize_domain(value: str) -> str:
    d = value.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(d):
        raise ValueError(f"Not a valid domain name: {value!r}")
    return d


def in_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def load_scope(path: Path) -> list[str]:
    """One domain per line; blank lines and #comments ignored."""
    entries = []
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            entries.append(normalize_domain(line))
    return entries


def target_in_scope(target: str, scope: list[str]) -> bool:
    return any(in_domain(target, s) for s in scope)
