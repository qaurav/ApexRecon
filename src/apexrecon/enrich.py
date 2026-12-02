"""IP context, in two passes, on the IPs resolved during triage (so wildcard noise is never enriched).

Pass 1 (ownership): RDAP network name, Team Cymru ASN lookup (a DNS query), CDN detection.
Pass 2 (exposure):  Shodan InternetDB (free), plus Shodan and Censys if keys are set. Skipped for CDN IPs,
because their ports describe the CDN edge, not the organization's servers.
"""
from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Awaitable

from .config import Settings
from .http import HttpClient, SourceError
from .models import IPRecord, ScanResult
from .schemas import CensysHost, InternetDB, RdapIP, ShodanHost

_CDN_NAMES = {"CLOUDFLARE": "Cloudflare", "AKAMAI": "Akamai", "FASTLY": "Fastly", "INCAPSULA": "Imperva",
              "IMPERVA": "Imperva", "SUCURI": "Sucuri", "EDGECAST": "Edgio", "CLOUDFRONT": "Amazon CloudFront",
              "STACKPATH": "StackPath", "CDN77": "CDN77", "BUNNY": "bunny.net"}


def _service_order(service: str) -> tuple[int, str]:
    """Sort '443/nginx' style entries by port number, not as text (so 443 comes before 3306)."""
    port = service.split("/", 1)[0]
    return (int(port) if port.isdigit() else 0, service)


def detect_cdn(network: str | None) -> str | None:
    """Name the CDN/WAF from an RDAP network name or an AS name, if any."""
    upper = (network or "").upper()
    return next((label for key, label in _CDN_NAMES.items() if key in upper), None)


def cymru_name(ip: str) -> str:
    """DNS name for Team Cymru's IP-to-ASN mapping service."""
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    return ".".join(reversed(addr.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"


async def _rdap(ip: str, http: HttpClient, rec: IPRecord) -> None:
    data = await http.get_as(RdapIP, f"https://rdap.org/ip/{ip}", empty=None, allow_404=True)
    if data:
        rec.network = data.name or None
        rec.ip_range = f"{data.startAddress}-{data.endAddress}"
        rec.country = data.country or rec.country


async def _txt(resolver: object, name: str) -> list[str]:
    """TXT records for a name; raises SourceError when the lookup FAILED (as opposed to 'no such record')."""
    lookup = getattr(resolver, "lookup", None)
    if lookup is not None:
        answer = await lookup(name, "TXT")
        if answer.status == "error":
            raise SourceError(f"DNS {answer.error} for {name}")
        return list(answer.values)
    query = getattr(resolver, "query", None)
    return list(await query(name, "TXT")) if query is not None else []


async def _cymru(ip: str, resolver: object, rec: IPRecord, as_names: dict[str, str]) -> None:
    txt = await _txt(resolver, cymru_name(ip))
    if not txt:
        return                                                   # no mapping for this address: a definite answer
    parts = [p.strip() for p in txt[0].split("|")]            # ASN | prefix | country | registry | date
    if len(parts) < 3 or not parts[0]:
        return
    rec.asn, rec.prefix = parts[0].split()[0], parts[1] or None
    rec.country = rec.country or (parts[2] or None)
    if rec.asn not in as_names:
        name = await _txt(resolver, f"AS{rec.asn}.asn.cymru.com")
        as_names[rec.asn] = name[0].split("|")[-1].strip() if name else ""
    rec.as_name = as_names[rec.asn] or None


async def _internetdb(ip: str, http: HttpClient, rec: IPRecord) -> None:
    data = await http.get_as(InternetDB, f"https://internetdb.shodan.io/{ip}", empty=None, allow_404=True)
    if data:
        rec.ports = sorted(set(rec.ports) | set(data.ports))
        rec.hostnames = sorted(set(rec.hostnames) | set(data.hostnames))[:10]


async def _shodan(ip: str, http: HttpClient, rec: IPRecord, key: str) -> None:
    data = await http.get_as(ShodanHost, f"https://api.shodan.io/shodan/host/{ip}", empty=None, allow_404=True, params={"key": key})
    if data:
        rec.ports = sorted(set(rec.ports) | set(data.ports))
        rec.hostnames = sorted(set(rec.hostnames) | set(data.hostnames))[:10]
        rec.services += [f"{b.port}/{(b.product + ' ' + b.version).strip()}" for b in data.data if b.product]


async def _censys(ip: str, http: HttpClient, rec: IPRecord, key: str) -> None:
    """Censys Platform API: one Personal Access Token, sent as a Bearer token."""
    data = await http.get_as(CensysHost, f"https://api.platform.censys.io/v3/global/asset/host/{ip}", empty=None, allow_404=True,
                             headers={"Authorization": f"Bearer {key}", "Accept": "application/vnd.censys.api.v3.host.v1+json"})
    if not data:
        return
    res = data.result.resource
    for svc in res.services:
        if not svc.port:
            continue
        rec.ports = sorted(set(rec.ports) | {svc.port})
        product = next((x.product for x in svc.software if x.product), "")
        rec.services.append(f"{svc.port}/{product or svc.protocol.lower() or svc.transport_protocol}".rstrip("/"))
    names = {n.lower() for n in res.dns.names + res.dns.reverse_dns.names}
    rec.hostnames = sorted(set(rec.hostnames) | names)[:10]
    if not rec.asn and res.autonomous_system.asn:
        rec.asn, rec.as_name = res.autonomous_system.asn, rec.as_name or res.autonomous_system.name or None


WEB_PORTS = {80, 443, 8080, 8443}


def classify_origin(rec: IPRecord, domain: str) -> None:
    """Label a historical address: could it be the origin server behind a CDN? (passive evidence only)"""
    if not rec.historical:
        return
    hosts = ", ".join(rec.seen_for[:3])
    if rec.cdn:
        rec.risk, rec.note = "info", f"Historical address of {rec.cdn} (seen for {hosts}); not an origin server."
        return
    evidence = []
    if set(rec.ports) & WEB_PORTS:
        evidence.append("web ports are open in cached scan data")
    if any(h == domain or h.endswith("." + domain) for h in rec.hostnames):
        evidence.append("the IP intelligence databases list hostnames of the target domain for it")
    if evidence:
        rec.risk = "medium"
        rec.note = (f"Possible origin server: this address was seen in passive DNS for {hosts}, and {' and '.join(evidence)}. "
                    "If it still serves the site, a CDN in front of it can be bypassed. Verify only with authorization.")
    else:
        rec.risk = "low"
        rec.note = f"Historical address seen in passive DNS for {hosts}; no evidence in cached data that it still serves the site."


Tagged = tuple[str, str | None]


async def _tag(source: str, job: Awaitable[None]) -> Tagged:
    """Run one lookup; a SourceError becomes (source, message) so it can be counted instead of lost."""
    try:
        await job
        return source, None
    except SourceError as e:
        return source, str(e)


def _health(results: list[Tagged], source: str, label: str) -> str | None:
    mine = [err for name, err in results if name == source]
    if not mine:
        return None
    failures = [e for e in mine if e]
    if failures:
        return f"partial: {len(failures)} of {len(mine)} {label} lookups failed (e.g. {failures[0]}). Those addresses lack this data; re-run to complete"
    return f"ok: {len(mine)} of {len(mine)} addresses"


async def enrich_ips(scan: ScanResult, http: HttpClient, settings: Settings, resolver: object | None = None) -> None:
    records = scan.ips[: settings.max_ips]
    if not records:
        return
    as_names: dict[str, str] = {}
    status = scan.source_status

    jobs = [_tag("rdap-ip", _rdap(r.ip, http, r)) for r in records]
    if resolver is not None:
        jobs += [_tag("asn-lookup", _cymru(r.ip, resolver, r, as_names)) for r in records]
    else:
        status["asn-lookup"] = "skipped: DNS resolution is disabled"
    first = list(await asyncio.gather(*jobs))
    for r in records:
        r.cdn = detect_cdn(r.network) or detect_cdn(r.as_name)
    for source, label in (("rdap-ip", "RDAP"), ("asn-lookup", "ASN")):
        line = _health(first, source, label)
        if line:
            status[source] = line

    origin = [r for r in records if not r.cdn]                 # CDN edge ports are not the organization's exposure
    if not origin:
        status["ip-exposure"] = "skipped: every address is behind a CDN (edge ports are not the organization's exposure)"
        for r in records:
            classify_origin(r, scan.domain)
        return
    jobs = [_tag("internetdb", _internetdb(r.ip, http, r)) for r in origin]
    if settings.shodan_key:
        jobs += [_tag("shodan", _shodan(r.ip, http, r, settings.shodan_key)) for r in origin]
    if settings.censys_key:
        jobs += [_tag("censys", _censys(r.ip, http, r, settings.censys_key)) for r in origin[: settings.censys_max_ips]]
    second = list(await asyncio.gather(*jobs))
    for source, label in (("internetdb", "InternetDB"), ("shodan", "Shodan"), ("censys", "Censys")):
        line = _health(second, source, label)
        if line:
            status[source] = line
    for r in origin:
        r.services = sorted(set(r.services), key=_service_order)
    for r in records:
        classify_origin(r, scan.domain)
