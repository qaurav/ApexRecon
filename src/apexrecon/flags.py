"""Risk hints: tag hostnames whose labels suggest sensitive or forgotten systems."""
from __future__ import annotations

import re

_KEYWORDS: dict[str, set[str]] = {
    "backup": {"backup", "backups", "bak", "old", "archive", "legacy"},
    "admin-panel": {"admin", "cpanel", "whm", "webdisk", "panel", "manage", "dashboard", "phpmyadmin", "portal"},
    "dev-staging": {"dev", "test", "staging", "stage", "uat", "qa", "demo", "sandbox", "beta"},
    "remote-access": {"vpn", "rdp", "ssh", "remote", "citrix", "gateway"},
    "devops": {"jenkins", "gitlab", "git", "jira", "grafana", "kibana", "sonar", "ci"},
    "database": {"db", "mysql", "sql", "mongo", "redis", "elastic", "postgres"},
    "api": {"api", "graphql"},
}


def tag_hostname(host: str, domain: str) -> list[str]:
    rel = host[: -len(domain)] if host.endswith(domain) else host
    tokens = {t for t in re.split(r"[.\-_0-9]+", rel) if t}
    return sorted(tag for tag, words in _KEYWORDS.items() if tokens & words)
