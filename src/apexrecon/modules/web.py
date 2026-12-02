"""Module 2: Web & Cloud Intelligence.

* Wayback Machine CDX index -> notable routes (APIs, admin panels, sensitive files) and extra hostnames.
  Static assets are filtered out. Only the archive is queried, never the target.
* Cloud storage bucket candidates built from the domain name. By default these are only LISTED
  (status "unchecked"); with --check-buckets each name is checked with one HEAD request to the cloud
  provider (never to the target) and no bucket contents are ever read.
"""
from __future__ import annotations

import asyncio
import re
from collections import Counter
from urllib.parse import urlsplit

from ..config import Settings
from ..http import HttpClient, SourceError
from ..models import Finding, ModuleResult
from ..schemas import CdxRows
from ..risk import ORDER, classify_route
from ..util import in_domain
from .base import ReconModule

CDX = "https://web.archive.org/cdx/search/cdx"
SUFFIXES = ["dev", "test", "staging", "prod", "backup", "assets", "media", "static",
            "data", "files", "uploads", "logs", "public", "internal"]


async def cdx_get(http: HttpClient, s: Settings, params: object) -> list[list[str]]:
    """Wayback CDX query: slow endpoint, so a longer timeout, two attempts, then one pause-and-retry."""
    try:
        return await http.get_as(CdxRows, CDX, empty=[], params=params, timeout=s.wayback_timeout, retries=2)
    except SourceError:
        await asyncio.sleep(s.retry_pause)
        return await http.get_as(CdxRows, CDX, empty=[], params=params, timeout=s.wayback_timeout, retries=2)


MAX_PER_GROUP = 5     # at most this many routes per (host, category, first path segment)


# The archive is huge and sorted by host, so asking for "the first N URLs" mostly returns junk. Two targeted
# queries instead: (A) only URLs whose path looks interesting, chosen by the server, (B) one row per host.
INTERESTING = (r"original:.*(admin|login|signin|api|rest|graphql|wp-json|swagger|openapi|phpmyadmin|cpanel|"
               r"actuator|debug|console|\.env|\.git|\.svn|\.sql|\.bak|\.old|\.zip|\.tar|\.gz|\.log|\.conf|\.ini|"
               r"backup|dump).*")


async def wayback_routes(domain: str, http: HttpClient, s: Settings) -> tuple[list[Finding], int]:
    base = [("url", domain), ("matchType", "domain"), ("output", "json"), ("fl", "original,statuscode"),
            ("filter", "statuscode:200")]
    rows_a = (await cdx_get(http, s, base + [("filter", INTERESTING), ("collapse", "urlkey"), ("limit", str(s.max_wayback))]))[1:]
    rows_b = (await cdx_get(http, s, base + [("collapse", "urlkey:36"), ("limit", "1500")]))[1:]
    rows = rows_a + rows_b                                   # first row of each response is the header
    hosts: set[str] = set()
    routes: dict[str, Finding] = {}
    groups: Counter[tuple[str, str, str]] = Counter()
    for row in rows:
        parts = urlsplit(str(row[0]))
        host = (parts.hostname or "").lower()
        if not host or not in_domain(host, domain):
            continue
        hosts.add(host)
        path = parts.path or "/"
        cls = classify_route(path)                           # drops static files, blog archives, crawler traps
        if not cls:
            continue
        url = f"{parts.scheme}://{host}{path}"
        group = (host, cls[0], path.strip("/").split("/")[0])
        if url not in routes and groups[group] < MAX_PER_GROUP:
            groups[group] += 1
            routes[url] = Finding(kind="route", value=url, source="wayback",
                                  attrs={"category": cls[0], "risk": cls[1], "host": host})
    notable = sorted(routes.values(), key=lambda f: (-ORDER.index(f.attrs["risk"]), f.value))[: s.max_routes]
    out = notable + [Finding(kind="subdomain", value=h, source="wayback") for h in sorted(hosts)]
    return out, len(rows)


def bucket_candidates(domain: str) -> dict[str, list[str]]:
    label = domain.split(".")[0]
    dashed = domain.replace(".", "-")
    bases = list(dict.fromkeys([label, dashed]))
    dashed_names = []
    for b in bases:
        dashed_names += [b] + [f"{b}-{x}" for x in SUFFIXES] + [f"{x}-{b}" for x in SUFFIXES]
    azure = {re.sub(r"[^a-z0-9]", "", n) for n in dashed_names}
    return {
        "s3": list(dict.fromkeys(dashed_names)),
        "gcs": list(dict.fromkeys(dashed_names)),
        "azure": sorted(n for n in azure if 3 <= len(n) <= 24),
    }


def bucket_url(provider: str, name: str) -> str:
    return {"s3": f"https://{name}.s3.amazonaws.com/",
            "gcs": f"https://storage.googleapis.com/{name}",
            "azure": f"https://{name}.blob.core.windows.net/"}[provider]


def classify_bucket(provider: str, code: int | None) -> tuple[str, str] | None:
    """(access_status, risk) if the bucket exists, else None."""
    if provider == "azure":
        return ("account exists", "info") if code is not None else None
    if code == 200:
        return "public", "critical"       # anonymous request succeeded
    if code == 403:
        return "private", "info"
    if code in (301, 302, 307):
        return "exists", "info"           # redirect to the bucket's region
    return None


async def check_buckets(domain: str, http: HttpClient, s: Settings) -> tuple[list[Finding], int]:
    cands = [(p, n) for p, names in bucket_candidates(domain).items() for n in names]
    if not s.check_buckets:
        return [Finding(kind="bucket", value=bucket_url(p, n), source="candidate",
                        attrs={"provider": p, "access": "unchecked", "risk": "info"}) for p, n in cands], len(cands)
    codes = await asyncio.gather(*(http.status(bucket_url(p, n)) for p, n in cands))
    out = []
    for (p, n), code in zip(cands, codes, strict=True):
        res = classify_bucket(p, code)
        if res:
            out.append(Finding(kind="bucket", value=bucket_url(p, n), source="cloud-check",
                               attrs={"provider": p, "access": res[0], "risk": res[1]}))
    return out, len(cands)


class WebModule(ReconModule):
    name = "web"

    async def run(self, domain: str, http: HttpClient, settings: Settings) -> ModuleResult:
        res = ModuleResult(module=self.name)
        try:
            found, total = await wayback_routes(domain, http, settings)
            res.findings += found
            n = sum(1 for f in found if f.kind == "route")
            res.source_status["wayback"] = f"ok: {total} archived URLs scanned, {n} notable routes"
        except SourceError as e:
            res.source_status["wayback"] = f"failed: {e}"
        found, total = await check_buckets(domain, http, settings)
        res.findings += found
        if settings.check_buckets:
            res.source_status["cloud-buckets"] = f"ok: {len(found)} of {total} candidate names exist"
        else:
            res.source_status["cloud-buckets"] = f"unchecked: {total} candidate names listed (use --check-buckets to test them)"
        return res
