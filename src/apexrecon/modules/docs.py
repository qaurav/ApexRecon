"""Module 3: Document Metadata.

Finds PDF/DOCX/XLSX documents through the Wayback Machine index. With --fetch-docs the ARCHIVED copy is
downloaded from web.archive.org (the target's own servers are never contacted), parsed in memory, and its
metadata (authors, software versions, internal paths) is reported.
"""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from ..config import Settings
from ..http import HttpClient, SourceError
from ..metadata import extract_metadata
from ..models import Finding, ModuleResult
from ..util import in_domain
from .base import ReconModule
from .dorks import NO_SEARCH_KEY, search_provider, search_urls
from .web import cdx_get

_EXT_FILTER = r"original:.*\.(pdf|docx|xlsx)$"


async def search_documents(domain: str, http: HttpClient, s: Settings, res: ModuleResult) -> dict[str, str]:
    """Documents the search engine indexed for the domain (official search API; needs a key)."""
    if search_provider(s) is None:
        res.source_status["search-docs"] = f"skipped: {NO_SEARCH_KEY}"
        return {}
    found: dict[str, str] = {}
    try:
        for ext in ("pdf", "docx", "xlsx"):
            for url in await search_urls(f"site:{domain} filetype:{ext}", http, s):
                host = (urlsplit(url).hostname or "").lower()
                if host and in_domain(host, domain) and url.lower().split("?")[0].endswith("." + ext):
                    found[url] = ext
            await asyncio.sleep(s.dork_delay)
        res.source_status["search-docs"] = f"ok: {len(found)} documents indexed by the search engine"
    except SourceError as e:
        res.source_status["search-docs"] = f"failed: {e}"
    return found


class DocsModule(ReconModule):
    name = "docs"

    async def run(self, domain: str, http: HttpClient, settings: Settings) -> ModuleResult:
        res = ModuleResult(module=self.name)
        try:
            rows = await cdx_get(http, settings, [
                ("url", domain), ("matchType", "domain"), ("output", "json"), ("fl", "timestamp,original"),
                ("collapse", "urlkey"), ("filter", "statuscode:200"), ("filter", _EXT_FILTER), ("limit", "300")])
        except SourceError as e:
            res.source_status["wayback-docs"] = f"failed: {e}"
            return res
        docs: dict[str, tuple[str, str]] = {}
        for ts, url in (rows or [])[1:]:
            host = (urlsplit(url).hostname or "").lower()
            if host and in_domain(host, domain):
                docs.setdefault(url, (ts, url.rsplit(".", 1)[-1].lower()))
        res.source_status["wayback-docs"] = f"ok: {len(docs)} documents indexed"
        searched = await search_documents(domain, http, settings, res)
        docs_from_search = {u: ("", e) for u, e in searched.items() if u not in docs}

        chosen = list(docs.items())[: settings.max_docs]
        archive = {u: f"https://web.archive.org/web/{ts}id_/{u}" for u, (ts, _e) in chosen}
        metas: dict[str, dict[str, str]] = {}
        if settings.fetch_docs:
            blobs = await asyncio.gather(*(http.get_bytes(archive[u], max_bytes=settings.max_doc_bytes) for u, _ in chosen))
            for (u, (_ts, ext)), blob in zip(chosen, blobs, strict=True):
                if blob:
                    metas[u] = extract_metadata(ext, blob)
            res.source_status["doc-metadata"] = f"ok: metadata read from {sum(1 for m in metas.values() if m)} of {len(chosen)} documents"
        else:
            res.source_status["doc-metadata"] = "skipped: use --fetch-docs to download archived copies and read metadata"

        for u, (_ts, ext) in {**docs, **docs_from_search}.items():
            attrs = {"ext": ext, "archive_url": archive.get(u, "")}
            attrs.update({f"meta.{k}": v for k, v in metas.get(u, {}).items()})
            res.findings.append(Finding(kind="document", value=u, source="wayback", attrs=attrs))
            for field in ("author", "last_modified_by"):
                name = metas.get(u, {}).get(field)
                if name:
                    res.findings.append(Finding(kind="identity", value=name, source="doc-metadata",
                                                attrs={"type": "username", "detail": f"{field} in {u}", "risk": "low"}))
            for login in filter(None, (x.strip() for x in metas.get(u, {}).get("path_users", "").split(";"))):
                res.findings.append(Finding(kind="identity", value=login, source="doc-metadata",
                                            attrs={"type": "username", "detail": f"OS account name in a file path inside {u}", "risk": "medium"}))
        return res
