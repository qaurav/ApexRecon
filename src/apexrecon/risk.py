"""Risk vocabulary and classification rules shared by modules and reports."""
from __future__ import annotations

import re

ORDER = ["info", "low", "medium", "high", "critical"]


def max_risk(*levels: str) -> str:
    return max(levels or ("info",), key=ORDER.index)


_TAG_RISK = {"takeover-candidate": "high", "new-cert": "low", "backup": "high", "admin-panel": "high", "database": "high", "dev-staging": "medium",
             "remote-access": "medium", "devops": "medium", "api": "low"}


def subdomain_risk(tags: list[str]) -> str:
    return max_risk(*(_TAG_RISK.get(t, "info") for t in tags))


_STATIC = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|js|map|woff2?|ttf|eot|otf|webp|mp[34]|webm)$", re.I)
_SENSITIVE = re.compile(r"(\.(env|bak|old|orig|sql|sqlite|db|zip|tar|gz|tgz|7z|rar|log|conf|cfg|ini|key|pem|swp)$)"
                        r"|(/\.(git|svn|env|ds_store|htpasswd)(/|$))", re.I)
_DEBUG = re.compile(r"/(actuator|server-status|server-info|phpinfo\.php|debug)(/|$|\.)", re.I)
_ADMIN = re.compile(r"/(wp-admin|phpmyadmin|cpanel|administrator|admin|manager/html|console)(/|$|\.)", re.I)
_APIDOCS = re.compile(r"/(swagger(-ui)?|openapi|api-docs|redoc|graphiql)([/.\-]|$)", re.I)
_LOGIN = re.compile(r"/(wp-login\.php|login|signin|sign-in|sso)(/|$|\.)", re.I)
_API = re.compile(r"/(api|rest|graphql|wp-json)(/|$)", re.I)
_SKIP = re.compile(r"^/(author|tag|category|feed|page)(/|$)", re.I)   # blog archive pages, not admin/API surface


def is_crawler_trap(path: str) -> bool:
    """Archived URLs like /a/page/2/b/v1/page/2/b/v1 come from crawler loops, not real routes."""
    segs = [x for x in path.split("/") if x]
    words = [x.lower() for x in segs if not x.isdigit()]
    return len(segs) > 8 or any(words.count(w) >= 2 for w in set(words))


def host_risk(tags: list[str], dns_status: str | None) -> str:
    """Hostname risk. A name that no longer resolves (certificate history only) is capped at 'low'."""
    if "takeover-candidate" in tags:
        return "high"                    # unresolved by definition, but still the most important host finding
    r = subdomain_risk(tags)
    return "low" if dns_status == "unresolved" and ORDER.index(r) > ORDER.index("low") else r


def classify_route(path: str) -> tuple[str, str] | None:
    """(category, risk) for notable URL paths; None for ordinary pages and static assets."""
    if _STATIC.search(path) or _SKIP.match(path) or is_crawler_trap(path):
        return None
    for rx, cat, risk in ((_SENSITIVE, "sensitive-file", "high"), (_DEBUG, "debug-endpoint", "high"),
                          (_ADMIN, "admin-panel", "high"), (_APIDOCS, "api-docs", "medium"),
                          (_LOGIN, "login-portal", "medium"), (_API, "api-route", "low")):
        if rx.search(path):
            return cat, risk
    return None
