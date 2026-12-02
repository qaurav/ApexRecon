"""False-positive triage.

1. Wildcard DNS detection: query random nonexistent names in each zone; if they resolve, the zone has
   a wildcard record and hosts that resolve only to those IPs are discarded as false positives.
2. DNS resolution of every discovered hostname (A/AAAA).
3. Optional HEAD probe (--probe) to see which resolved hosts answer over HTTP(S). OFF by default
   because it sends requests to the organization's own web servers.
"""
from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from .config import Settings
from .models import ScanResult

MAX_ZONES = 25
NONCES_PER_ZONE = 3


class Resolver(Protocol):
    async def resolve(self, name: str) -> set[str]: ...


@dataclass(frozen=True)
class DnsAnswer:
    """The result of one DNS lookup, keeping a real answer apart from a failed lookup.

    ok       the records are in `values`
    nodata   the name exists but has no record of this type (a definite answer)
    nxdomain the name does not exist (a definite answer)
    error    timeout, SERVFAIL or similar: we do NOT know the answer
    """
    values: list[str]
    status: str
    error: str = ""


class DnsResolver:
    """Async DNS through dnspython. Never confuses "no such record" with "the lookup failed"."""

    def __init__(self, settings: Settings):
        self._r = dns.asyncresolver.Resolver()
        self._r.lifetime = settings.dns_timeout
        self._r.timeout = settings.dns_timeout
        if settings.dns_nameservers:
            self._r.nameservers = list(settings.dns_nameservers)
        self._sem = asyncio.Semaphore(settings.dns_concurrency)
        self._attempts = max(1, settings.dns_attempts)
        self._pause = settings.dns_retry_pause

    async def lookup(self, name: str, rtype: str) -> DnsAnswer:
        """One lookup with a retry for transient failures. TXT chunks are joined; other types as text."""
        last_error = ""
        for attempt in range(self._attempts):
            async with self._sem:
                try:
                    answer = await self._r.resolve(name, rtype)
                except dns.resolver.NXDOMAIN:
                    return DnsAnswer([], "nxdomain")
                except dns.resolver.NoAnswer:
                    return DnsAnswer([], "nodata")
                except (dns.exception.SyntaxError, dns.exception.FormError):
                    return DnsAnswer([], "nxdomain", "invalid name")     # a malformed name cannot exist
                except dns.exception.DNSException as e:                 # Timeout, NoNameservers (SERVFAIL), ...
                    last_error = type(e).__name__
                else:
                    if rtype == "TXT":
                        values = [b"".join(rd.strings).decode("utf-8", "replace") for rd in answer]
                    else:
                        values = [rd.to_text().rstrip(".") for rd in answer]
                    return DnsAnswer(values, "ok")
            if attempt < self._attempts - 1:
                await asyncio.sleep(self._pause)
        return DnsAnswer([], "error", last_error or "unknown error")

    async def resolve_ex(self, name: str) -> tuple[set[str], str | None]:
        """(addresses, error). `error` is set only when there are no addresses AND a lookup failed."""
        a, aaaa = await asyncio.gather(self.lookup(name, "A"), self.lookup(name, "AAAA"))
        ips = set(a.values) | set(aaaa.values)
        error = next((x.error for x in (a, aaaa) if x.status == "error"), None)
        return ips, (None if ips else error)

    async def resolve(self, name: str) -> set[str]:
        return (await self.resolve_ex(name))[0]

    async def query(self, name: str, rtype: str) -> list[str]:
        return (await self.lookup(name, rtype)).values

    async def cname(self, name: str) -> str | None:
        found = await self.query(name, "CNAME")
        return found[0].lower() if found else None


async def resolve_status(resolver: Resolver, name: str) -> tuple[set[str], str | None]:
    """(addresses, error) from any resolver; test doubles without error reporting never report errors."""
    ex = getattr(resolver, "resolve_ex", None)
    if ex is not None:
        return await ex(name)                                          # type: ignore[no-any-return]
    return await resolver.resolve(name), None


class HeadProber:
    """HEAD request only (headers, no body). Any HTTP response, even 403, means the host is live."""

    def __init__(self, settings: Settings):
        self._sem = asyncio.Semaphore(settings.probe_concurrency)
        self._client = httpx.AsyncClient(timeout=settings.timeout, verify=False, follow_redirects=False,
                                         headers={"User-Agent": settings.user_agent})

    async def probe(self, host: str) -> tuple[int | None, str | None]:
        async with self._sem:
            for scheme in ("https", "http"):
                try:
                    r = await self._client.request("HEAD", f"{scheme}://{host}/")
                except httpx.HTTPError:
                    continue
                return r.status_code, r.headers.get("server")
        return None, None

    async def aclose(self) -> None:
        await self._client.aclose()


def ancestor_zones(host: str, domain: str) -> list[str]:
    """Parent zones of host inside domain: a.b.example.com -> [b.example.com, example.com]."""
    labels = host.split(".")
    depth = domain.count(".") + 1
    return [".".join(labels[i:]) for i in range(1, len(labels) - depth + 1)]


async def detect_wildcards(zones: list[str], resolver: Resolver, errors: list[str] | None = None) -> dict[str, set[str]]:
    """zone -> IPs returned for random nonexistent names (only zones that have a wildcard).

    A zone whose probes ALL failed (timeouts) cannot be judged; it is appended to `errors` if given."""
    async def check(zone: str) -> tuple[str, set[str]]:
        names = [f"apexrecon-{uuid.uuid4().hex[:10]}.{zone}" for _ in range(NONCES_PER_ZONE)]
        answers = await asyncio.gather(*(resolve_status(resolver, n) for n in names))
        ips = set().union(*(a for a, _e in answers))
        if not ips and errors is not None and all(e for _a, e in answers):
            errors.append(zone)
        return zone, ips

    return {z: ips for z, ips in await asyncio.gather(*(check(z) for z in zones)) if ips}


async def triage(scan: ScanResult, resolver: Resolver, settings: Settings, *, probe: bool = False) -> None:
    domain = scan.domain
    names = [s.name for s in scan.subdomains]
    zones = sorted({z for n in names for z in ancestor_zones(n, domain)} | {domain},
                   key=lambda z: (z.count("."), z))[:MAX_ZONES]
    wild_errors: list[str] = []
    wild = await detect_wildcards(zones, resolver, wild_errors)
    answers = await asyncio.gather(*(resolve_status(resolver, n) for n in names))

    unknown = 0
    for sub, (ips, error) in zip(scan.subdomains, answers, strict=True):
        sub.resolved_ips = ips
        wild_ips = set().union(*(wild.get(z, set()) for z in ancestor_zones(sub.name, domain)))
        if not ips:
            if error:
                sub.dns_status = "unknown"        # the lookup FAILED: we do not know whether the host exists
                unknown += 1
            else:
                sub.dns_status = "unresolved"
        elif wild_ips and ips <= wild_ips:
            sub.dns_status = "wildcard"
        else:
            sub.dns_status = "resolved"
    scan.wildcard_enabled = bool(wild)
    scan.wildcard_ips = sorted(set().union(*wild.values())) if wild else []
    problems = []
    if unknown:
        problems.append(f"{unknown} of {len(names)} hostname lookups failed")
    if wild_errors:
        problems.append(f"{len(wild_errors)} of {len(zones)} wildcard checks failed")
    scan.source_status["dns-resolution"] = (
        "partial: " + "; ".join(problems) + ". Affected hosts are marked 'unknown'; re-run to complete" if problems
        else f"ok: {len(names)} hostnames checked, {len(wild)} wildcard zone(s) found")

    if probe:
        prober = HeadProber(settings)
        try:
            targets = [s for s in scan.subdomains if s.dns_status == "resolved"]
            probes = await asyncio.gather(*(prober.probe(s.name) for s in targets))
            for sub, (status, server) in zip(targets, probes, strict=True):
                sub.is_live, sub.http_status, sub.server = status is not None, status, server
        finally:
            await prober.aclose()
