"""Module 5: OSINT & Custom Dorks, run through an OFFICIAL search API (Serper, which returns Google results; free
Search). No search-engine scraping. Without a key the module is skipped; `apexrecon dorks` still prints the
queries with links for manual use.
"""
from __future__ import annotations

import asyncio
from urllib.parse import quote_plus, urlsplit

from ..config import Settings
from ..http import HttpClient, SourceError
from ..models import Finding, ModuleResult
from ..schemas import SerperResp
from ..util import in_domain
from .base import ReconModule

DORKS: list[tuple[str, str, str]] = [   # (category, risk, query template)
    ("sensitive-files", "high", "site:{d} ext:env OR ext:sql OR ext:bak OR ext:log"),
    ("exposed-config", "high", "site:{d} ext:conf OR ext:cfg OR ext:ini OR ext:yml"),
    ("directory-listing", "high", 'site:{d} intitle:"index of /"'),
    ("backup-files", "high", "site:{d} inurl:backup OR inurl:dump ext:zip OR ext:tar OR ext:gz"),
    ("credential-exposure", "high", 'site:{d} intext:"password" ext:txt OR ext:csv'),
    ("error-messages", "medium", 'site:{d} "sql syntax" OR "stack trace" OR "Warning: mysql"'),
    ("admin-portals", "medium", "site:{d} inurl:admin OR inurl:login OR inurl:portal"),
    ("api-docs", "medium", "site:{d} inurl:swagger OR inurl:api-docs OR inurl:openapi"),
    ("documents", "low", "site:{d} ext:pdf OR ext:docx OR ext:xlsx"),
    ("subdomain-discovery", "low", "site:*.{d} -www"),
]


def dorks_for(domain: str) -> list[tuple[str, str, str]]:
    return [(c, r, q.format(d=domain)) for c, r, q in DORKS]


def search_link(query: str) -> str:
    return "https://www.google.com/search?q=" + quote_plus(query)


def search_provider(s: Settings) -> str | None:
    """The search provider in use: Serper (real Google results, free credits without a card) if its key is set."""
    return "serper" if s.serper_key else None


NO_SEARCH_KEY = "no search key (set APEXRECON_SERPER_KEY: serper.dev gives 2,500 free credits, no credit card)"


async def _search(query: str, http: HttpClient, s: Settings) -> list[tuple[str, str]]:
    """(url, title) pairs from the Serper API (validated response)."""
    data = await http.post_as(SerperResp, "https://google.serper.dev/search", empty=SerperResp(),
                              json={"q": query, "num": 10},
                              headers={"X-API-KEY": s.serper_key or "", "Content-Type": "application/json"})
    return [(r.link, r.title) for r in data.organic]


async def search_urls(query: str, http: HttpClient, s: Settings) -> list[str]:
    return [u for u, _t in await _search(query, http, s) if u]


class DorksModule(ReconModule):
    name = "dorks"

    async def run(self, domain: str, http: HttpClient, settings: Settings) -> ModuleResult:
        res = ModuleResult(module=self.name)
        provider = search_provider(settings)
        if provider is None:
            res.source_status["search-api"] = f"skipped: {NO_SEARCH_KEY}. Or run `apexrecon dorks` for manual queries"
            return res
        seen: set[str] = set()
        failures = 0
        first_error = ""
        for category, risk, query in dorks_for(domain):
            try:
                hits = await _search(query, http, settings)
            except SourceError as e:
                failures += 1
                first_error = first_error or f"'{category}': {e}"
                hits = []
            for url, title in hits:
                host = (urlsplit(url).hostname or "").lower()
                if not host or not in_domain(host, domain) or url in seen:
                    continue
                seen.add(url)
                res.findings.append(Finding(kind="dork_hit", value=url, source=provider,
                                            attrs={"dork": query, "category": category, "risk": risk, "title": title[:120]}))
                res.findings.append(Finding(kind="subdomain", value=host, source="dork"))
            await asyncio.sleep(settings.dork_delay)
        total = len(DORKS)
        if failures == total:
            res.source_status[provider] = f"failed: all {total} queries failed (first error {first_error})"
        elif failures:
            res.source_status[provider] = (f"partial: {failures} of {total} queries failed (first error {first_error}); "
                                           f"{len(seen)} hits from the other {total - failures}. Re-run to complete")
        else:
            res.source_status[provider] = f"ok: {len(seen)} hits from {total} queries"
        return res
