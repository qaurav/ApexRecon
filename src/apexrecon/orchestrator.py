"""Pipeline: collect (modules, concurrent) -> merge -> triage (DNS + wildcard, optional probe) -> DNS audit -> IP enrichment."""
from __future__ import annotations

import asyncio
from datetime import date, datetime, timezone
from typing import Callable

from .config import Settings
from .dnsaudit import audit_dns
from .enrich import enrich_ips
from .flags import tag_hostname
from .http import HttpClient
from .models import (BucketRecord, DocumentRecord, DorkHit, Finding, IdentityRecord, IPRecord, ModuleResult,
                     RouteRecord, ScanResult, SubdomainRecord)
from .modules import REGISTRY
from .risk import ORDER
from .triage import DnsResolver, Resolver, triage

NEW_CERT_DAYS = 30
Event = Callable[[str, str], None]      # (kind, name): kind is "module" or "stage"; used for progress bars


def merge(domain: str, results: list[ModuleResult]) -> ScanResult:
    subs: dict[str, SubdomainRecord] = {}
    ips: dict[str, IPRecord] = {}
    buckets: dict[str, BucketRecord] = {}
    routes: dict[str, RouteRecord] = {}
    docs: dict[str, DocumentRecord] = {}
    ident: dict[tuple[str, str, str], IdentityRecord] = {}
    hits: dict[str, DorkHit] = {}
    scan = ScanResult(domain=domain, modules=[r.module for r in results])

    for r in results:
        scan.source_status.update(r.source_status)
        scan.errors.extend(f"[{r.module}] {e}" for e in r.errors)

    findings: list[Finding] = [f for r in results for f in r.findings]
    for f in findings:
        a = f.attrs
        if f.kind == "subdomain":
            rec = subs.setdefault(f.value, SubdomainRecord(name=f.value, tags=tag_hostname(f.value, domain)))
            rec.sources.add(f.source)
            if "ip" in a:
                rec.ips.add(a["ip"])
                ips.setdefault(a["ip"], IPRecord(ip=a["ip"]))
            seen = a.get("cert_first_seen")
            if seen and (rec.first_cert_seen is None or seen < rec.first_cert_seen):
                rec.first_cert_seen = seen
        elif f.kind == "domain_info":
            scan.domain_info.update(a)
        elif f.kind == "route":
            routes.setdefault(f.value, RouteRecord(url=f.value, category=a["category"], risk=a["risk"],
                                                   source=f.source, host=a.get("host", "")))
        elif f.kind == "bucket":
            buckets.setdefault(f.value, BucketRecord(url=f.value, provider=a["provider"],
                                                     access_status=a["access"], risk=a.get("risk", "info")))
        elif f.kind == "document":
            meta = {k[5:]: v for k, v in a.items() if k.startswith("meta.")}
            docs.setdefault(f.value, DocumentRecord(url=f.value, ext=a.get("ext", ""),
                                                    archive_url=a.get("archive_url") or None, metadata=meta))
        elif f.kind == "identity":
            key = (a.get("type", "identity"), f.value, a.get("detail", ""))
            ident.setdefault(key, IdentityRecord(kind=key[0], value=f.value, source=f.source,
                                                 detail=key[2], risk=a.get("risk", "info")))
        elif f.kind == "dork_hit":
            hits.setdefault(f.value, DorkHit(url=f.value, dork=a.get("dork", ""), category=a.get("category", ""),
                                             risk=a.get("risk", "info"), title=a.get("title", "")))

    by_risk = lambda x: (-ORDER.index(x.risk), getattr(x, "url", ""))
    scan.subdomains = sorted(subs.values(), key=lambda s: s.name)
    scan.ips = sorted(ips.values(), key=lambda i: i.ip)
    scan.routes = sorted(routes.values(), key=by_risk)
    scan.buckets = sorted(buckets.values(), key=by_risk)
    scan.documents = sorted(docs.values(), key=lambda d: d.url)
    scan.identity = sorted(ident.values(), key=lambda i: (-ORDER.index(i.risk), i.kind, i.value))
    scan.dork_hits = sorted(hits.values(), key=by_risk)
    return scan


def historical_addresses(scan: ScanResult, live: set[str]) -> list[IPRecord]:
    """Addresses that passive DNS saw for a host but that no host resolves to today.

    For a host now behind a CDN these may be the ORIGIN server (the real server the CDN forwards to). They are
    enriched like any other address and labelled historical; whether they still serve the site is a question for
    an authorized tester, never answered by this tool."""
    hosts_by_ip: dict[str, set[str]] = {}
    for s in scan.subdomains:
        if s.dns_status == "wildcard":
            continue
        for ip in s.ips - s.resolved_ips - live:
            hosts_by_ip.setdefault(ip, set()).add(s.name)
    return [IPRecord(ip=ip, historical=True, seen_for=sorted(hosts)[:5]) for ip, hosts in sorted(hosts_by_ip.items())]


def flag_new_certs(scan: ScanResult, today: date | None = None) -> None:
    """Hosts whose first certificate is recent are new infrastructure: tag them 'new-cert'."""
    today = today or datetime.now(timezone.utc).date()
    for s in scan.subdomains:
        try:
            age = (today - date.fromisoformat(s.first_cert_seen or "")).days
        except ValueError:
            continue
        if 0 <= age <= NEW_CERT_DAYS and "new-cert" not in s.tags:
            s.tags.append("new-cert")


async def run_scan(domain: str, module_names: list[str], settings: Settings, *, resolve: bool = True,
                   probe: bool = False, resolver: Resolver | None = None, on_event: Event | None = None) -> ScanResult:
    unknown = [m for m in module_names if m not in REGISTRY]
    if unknown:
        raise ValueError(f"Unknown module(s): {', '.join(unknown)}. Available: {', '.join(REGISTRY)}")
    emit: Event = on_event or (lambda _k, _n: None)

    async with HttpClient(settings) as http:
        async def run_module(name: str) -> ModuleResult:
            result = await REGISTRY[name]().run(domain, http, settings)
            emit("module", name)
            return result

        results = await asyncio.gather(*(run_module(m) for m in module_names))
        scan = merge(domain, list(results))
        scan.options = [o for o, on in (("resolve", resolve), ("probe", probe), ("check-buckets", settings.check_buckets),
                                        ("fetch-docs", settings.fetch_docs)) if on]
        flag_new_certs(scan)
        dns_resolver: Resolver | None = None
        if resolve:
            dns_resolver = resolver or DnsResolver(settings)
            await triage(scan, dns_resolver, settings, probe=probe)
            emit("stage", "triage")
            await audit_dns(scan, dns_resolver)
            emit("stage", "dns-audit")
            live = {ip for s in scan.subdomains if s.dns_status == "resolved" for ip in s.resolved_ips}
            scan.ips = [IPRecord(ip=ip) for ip in sorted(live)] + historical_addresses(scan, live)
        await enrich_ips(scan, http, settings, resolver=dns_resolver)
        emit("stage", "enrich")
    return scan
