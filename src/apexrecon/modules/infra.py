"""Module 1: Infrastructure & Host Discovery (passive, third-party data only).

Subdomain sources: crt.sh and Certspotter (Certificate Transparency), urlscan.io, AlienVault OTX passive DNS,
VirusTotal (needs a key). Domain registration data comes from RDAP. IP ownership, ASN and open-port context is
added later by apexrecon.enrich, using the IPs resolved during triage.

No request in this module is sent to the target's own infrastructure. Every response is validated with the
Pydantic models in apexrecon.schemas.
"""
from __future__ import annotations

import asyncio
import ipaddress
from typing import Awaitable, Callable

from ..config import Settings
from ..http import HttpClient, SourceError, SourceSkipped
from ..models import Finding, ModuleResult
from ..schemas import CertspotterRow, CrtRow, OtxResp, RdapDomain, UrlscanResp, VtResp
from ..util import in_domain
from .base import ReconModule

Source = Callable[[str, HttpClient, Settings], Awaitable[tuple[list[Finding], str]]]   # (findings, status text)


def _clean_host(raw: str, domain: str) -> str | None:
    h = raw.strip().lower().lstrip("*.").rstrip(".")
    if " " in h or not in_domain(h, domain):
        return None
    return h


def _collect_certs(rows: list[tuple[str, str]], domain: str, source: str) -> list[Finding]:
    """rows = (hostname, not_before). Keeps the earliest certificate date per host."""
    first: dict[str, str] = {}
    for raw, not_before in rows:
        host = _clean_host(raw, domain)
        if not host:
            continue
        day = (not_before or "")[:10]
        if host not in first or (day and (not first[host] or day < first[host])):
            first[host] = day
    return [Finding(kind="subdomain", value=h, source=source, attrs={"cert_first_seen": d} if d else {})
            for h, d in first.items()]


def _hosts_text(findings: list[Finding]) -> str:
    return f"{len({f.value for f in findings if f.kind == 'subdomain'})} hostnames"


async def crtsh(domain: str, http: HttpClient, _s: Settings) -> tuple[list[Finding], str]:
    rows = await http.get_as(list[CrtRow], "https://crt.sh/", empty=[], params={"q": f"%.{domain}", "output": "json"})
    out = _collect_certs([(h, r.not_before) for r in rows for h in r.name_value.splitlines()], domain, "crt.sh")
    return out, _hosts_text(out)


async def certspotter(domain: str, http: HttpClient, _s: Settings) -> tuple[list[Finding], str]:
    rows = await http.get_as(list[CertspotterRow], "https://api.certspotter.com/v1/issuances", empty=[],
                             params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
    out = _collect_certs([(h, r.not_before) for r in rows for h in r.dns_names], domain, "certspotter")
    return out, _hosts_text(out)


async def urlscan(domain: str, http: HttpClient, _s: Settings) -> tuple[list[Finding], str]:
    url = "https://urlscan.io/api/v1/search/"
    data = await http.get_as(UrlscanResp, url, empty=UrlscanResp(), params={"q": f"domain:{domain}", "size": "100"})
    if not data.results:                                       # try the exact page-domain field as well
        try:
            data = await http.get_as(UrlscanResp, url, empty=UrlscanResp(), params={"q": f"page.domain:{domain}", "size": "100"})
        except SourceError:
            pass                                               # the first answer ("no results") stands
    hosts = {h for r in data.results if (h := _clean_host(r.page.domain, domain))}
    out = [Finding(kind="subdomain", value=h, source="urlscan") for h in sorted(hosts)]
    return out, f"{len(hosts)} hostnames ({len(data.results)} scan results returned)"


async def otx_passive_dns(domain: str, http: HttpClient, s: Settings) -> tuple[list[Finding], str]:
    headers = {"X-OTX-API-KEY": s.otx_api_key} if s.otx_api_key else None
    data = await http.get_as(
        OtxResp, f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", empty=OtxResp(),
        headers=headers, retries=None if s.otx_api_key else 2)
    out: list[Finding] = []
    for rec in data.passive_dns:
        host = _clean_host(rec.hostname, domain)
        if not host:
            continue
        attrs: dict[str, str] = {}
        if rec.record_type in ("A", "AAAA"):
            try:
                attrs["ip"] = str(ipaddress.ip_address(rec.address))
            except ValueError:
                pass
        out.append(Finding(kind="subdomain", value=host, source="otx", attrs=attrs))
    return out, _hosts_text(out)


async def virustotal(domain: str, http: HttpClient, s: Settings) -> tuple[list[Finding], str]:
    if not s.vt_api_key:
        raise SourceSkipped("no API key (set APEXRECON_VT_API_KEY)")
    out: list[Finding] = []
    url: str | None = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
    params: dict[str, str | int] | None = {"limit": 40}
    for _ in range(5):  # free tier is rate limited; cap pages
        if not url:
            break
        data = await http.get_as(VtResp, url, empty=VtResp(), params=params, headers={"x-apikey": s.vt_api_key})
        for item in data.data:
            host = _clean_host(item.id, domain)
            if host:
                out.append(Finding(kind="subdomain", value=host, source="virustotal"))
        url, params = data.links.next, None
    return out, _hosts_text(out)


def _vcard_name(vcard: object) -> str:
    try:
        for item in vcard[1]:                                  # type: ignore[index]
            if item[0] == "fn":
                return str(item[3])
    except (TypeError, IndexError, KeyError):
        pass
    return ""


async def rdap_domain(domain: str, http: HttpClient, _s: Settings) -> tuple[list[Finding], str]:
    """Registrar, key dates and name servers. Personal contact details are usually redacted by registries."""
    d = await http.get_as(RdapDomain, f"https://rdap.org/domain/{domain}", empty=None, allow_404=True)
    if d is None:
        return [], "no RDAP record (the TLD may not publish RDAP)"
    event = lambda action: next((e.eventDate[:10] for e in d.events if e.eventAction == action), "")
    registrar = next((_vcard_name(e.vcardArray) for e in d.entities if "registrar" in e.roles), "")
    info = {"registrar": registrar, "registered": event("registration"), "expires": event("expiration"),
            "last_changed": event("last changed"), "nameservers": "; ".join(n.ldhName.lower() for n in d.nameservers),
            "status": "; ".join(d.status)}
    info = {k: v for k, v in info.items() if v}
    return [Finding(kind="domain_info", value=domain, source="rdap", attrs=info)], f"registrar {registrar or 'not published'}"


SUBDOMAIN_SOURCES: dict[str, Source] = {
    "crt.sh": crtsh,
    "certspotter": certspotter,
    "urlscan": urlscan,
    "otx": otx_passive_dns,
    "virustotal": virustotal,
    "rdap-domain": rdap_domain,
}


class InfraModule(ReconModule):
    name = "infra"

    async def run(self, domain: str, http: HttpClient, settings: Settings) -> ModuleResult:
        result = ModuleResult(module=self.name)
        outcomes: dict[str, tuple[list[Finding], str] | BaseException] = {}
        retried: set[str] = set()
        pending = list(SUBDOMAIN_SOURCES)
        for attempt in range(2):                       # second pass retries only sources that failed
            got = await asyncio.gather(*(SUBDOMAIN_SOURCES[n](domain, http, settings) for n in pending),
                                       return_exceptions=True)
            failed = []
            for name, res in zip(pending, got, strict=True):
                outcomes[name] = res
                if isinstance(res, SourceError):
                    failed.append(name)
            if not failed or attempt == 1:
                break
            retried.update(failed)
            pending = failed
            await asyncio.sleep(settings.retry_pause)   # 502s and rate limits are often brief
        for name in SUBDOMAIN_SOURCES:
            res = outcomes[name]
            if isinstance(res, SourceSkipped):
                result.source_status[name] = f"skipped: {res}"
            elif isinstance(res, SourceError):
                result.source_status[name] = f"failed: {res}"
            elif isinstance(res, BaseException):
                raise res
            else:
                findings, text = res
                result.findings.extend(findings)
                result.source_status[name] = f"ok: {text}" + (" (after retry)" if name in retried else "")
        return result
