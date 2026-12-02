"""Typed data models shared by modules, orchestrator, storage, reports."""
from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field


def source_failed(status: str) -> bool:
    """True for a source that failed or only partly worked: its results may be incomplete."""
    return str(status).startswith(("failed", "partial"))


class Finding(BaseModel):
    """One raw observation from one source. Modules emit these; the orchestrator merges them."""
    kind: str          # subdomain | route | bucket | document | identity | dork_hit
    value: str
    source: str
    attrs: dict[str, str] = Field(default_factory=dict)


class ModuleResult(BaseModel):
    module: str
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    source_status: dict[str, str] = Field(default_factory=dict)   # source -> "ok: ..." | "failed: ..." | "skipped: ..."


class SubdomainRecord(BaseModel):
    name: str
    ips: set[str] = Field(default_factory=set)            # historical, from passive DNS
    resolved_ips: set[str] = Field(default_factory=set)   # from our own DNS lookup (triage)
    sources: set[str] = Field(default_factory=set)
    dns_status: str | None = None                         # resolved | unresolved | wildcard
    is_live: bool | None = None                           # only with --probe
    http_status: int | None = None
    server: str | None = None
    first_cert_seen: str | None = None
    tags: list[str] = Field(default_factory=list)         # risk hints, e.g. backup, admin-panel, takeover-candidate
    cname: str | None = None                              # CNAME target, if any (set by the DNS audit)


class IPRecord(BaseModel):
    ip: str
    network: str | None = None
    ip_range: str | None = None
    country: str | None = None
    ports: list[int] = Field(default_factory=list)
    cdn: str | None = None          # e.g. Cloudflare: ports and ownership describe the CDN edge, not the origin
    asn: str | None = None
    as_name: str | None = None
    prefix: str | None = None
    services: list[str] = Field(default_factory=list)   # e.g. '443/nginx 1.18' from Shodan / Censys
    historical: bool = False        # seen in passive DNS for a host, but NOT what the host resolves to now
    seen_for: list[str] = Field(default_factory=list)   # hosts this historical address was seen for
    hostnames: list[str] = Field(default_factory=list)  # hostnames the IP-intelligence databases know for it
    risk: str = "info"
    note: str = ""


class BucketRecord(BaseModel):
    url: str
    provider: str
    access_status: str      # public | private | exists | account exists | unchecked
    risk: str = "info"


class RouteRecord(BaseModel):
    url: str
    category: str           # sensitive-file | admin-panel | debug-endpoint | api-docs | login-portal | api-route
    risk: str
    source: str
    host: str


class DocumentRecord(BaseModel):
    url: str
    ext: str
    archive_url: str | None = None
    metadata: dict[str, str] = Field(default_factory=dict)


class IdentityRecord(BaseModel):
    kind: str               # email-pattern | code-reference | leak | username
    value: str
    source: str
    detail: str = ""
    risk: str = "info"


class DorkHit(BaseModel):
    url: str
    dork: str
    category: str
    risk: str
    title: str = ""


class DnsRecord(BaseModel):
    rtype: str              # NS | MX | SPF | DMARC | CAA | CNAME
    value: str
    note: str = ""
    risk: str = "info"


class ScanResult(BaseModel):
    domain: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    modules: list[str] = Field(default_factory=list)
    options: list[str] = Field(default_factory=list)
    subdomains: list[SubdomainRecord] = Field(default_factory=list)
    ips: list[IPRecord] = Field(default_factory=list)
    buckets: list[BucketRecord] = Field(default_factory=list)
    routes: list[RouteRecord] = Field(default_factory=list)
    documents: list[DocumentRecord] = Field(default_factory=list)
    identity: list[IdentityRecord] = Field(default_factory=list)
    dork_hits: list[DorkHit] = Field(default_factory=list)
    dns: list[DnsRecord] = Field(default_factory=list)
    domain_info: dict[str, str] = Field(default_factory=dict)   # registrar, dates, name servers (RDAP)
    errors: list[str] = Field(default_factory=list)
    source_status: dict[str, str] = Field(default_factory=dict)
    wildcard_enabled: bool = False
    wildcard_ips: list[str] = Field(default_factory=list)
