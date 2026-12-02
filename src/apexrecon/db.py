"""SQLite persistence (SQLAlchemy 2.0). Every scan is stored in full so the delta engine can compare scans."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import ForeignKey, String, Text, create_engine, inspect, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

from .models import ScanResult


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Target(Base):
    __tablename__ = "targets"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain_name: Mapped[str] = mapped_column(String(255), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=_now)
    wildcard_enabled: Mapped[bool] = mapped_column(default=False)
    scans: Mapped[list["Scan"]] = relationship(back_populates="target")


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"))
    started_at: Mapped[datetime] = mapped_column(default=_now)
    modules: Mapped[str] = mapped_column(String(255), default="")
    options: Mapped[str] = mapped_column(String(255), default="")
    source_status: Mapped[str] = mapped_column(Text, default="{}")      # JSON
    wildcard_ips: Mapped[str] = mapped_column(String(512), default="")
    ai_summary: Mapped[str | None] = mapped_column(Text, default=None)
    domain_info: Mapped[str | None] = mapped_column(Text, default=None)    # JSON: registrar, dates, name servers
    target: Mapped[Target] = relationship(back_populates="scans")


class Subdomain(Base):
    __tablename__ = "subdomains"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    subdomain: Mapped[str] = mapped_column(String(255))
    ip_addresses: Mapped[str] = mapped_column(String(512), default="")
    sources: Mapped[str] = mapped_column(String(255), default="")
    dns_status: Mapped[str | None] = mapped_column(String(20), default=None)   # resolved | unresolved | wildcard
    is_live: Mapped[bool | None] = mapped_column(default=None)
    http_status: Mapped[int | None] = mapped_column(default=None)
    server: Mapped[str | None] = mapped_column(String(255), default=None)
    first_cert_seen: Mapped[str | None] = mapped_column(String(10), default=None)
    tags: Mapped[str] = mapped_column(String(255), default="")
    cname: Mapped[str | None] = mapped_column(String(255), default=None)


class IPAsset(Base):
    __tablename__ = "ip_assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    ip_address: Mapped[str] = mapped_column(String(45))
    network: Mapped[str | None] = mapped_column(String(255), default=None)
    ip_range: Mapped[str | None] = mapped_column(String(100), default=None)
    country: Mapped[str | None] = mapped_column(String(8), default=None)
    open_ports: Mapped[str] = mapped_column(String(255), default="")
    cdn: Mapped[str | None] = mapped_column(String(64), default=None)
    asn: Mapped[str | None] = mapped_column(String(16), default=None)
    as_name: Mapped[str | None] = mapped_column(String(128), default=None)
    prefix: Mapped[str | None] = mapped_column(String(64), default=None)
    services: Mapped[str | None] = mapped_column(Text, default=None)
    historical: Mapped[bool | None] = mapped_column(default=None)
    seen_for: Mapped[str | None] = mapped_column(Text, default=None)
    hostnames: Mapped[str | None] = mapped_column(Text, default=None)
    risk_level: Mapped[str | None] = mapped_column(String(20), default=None)
    note: Mapped[str | None] = mapped_column(Text, default=None)


class CloudBucket(Base):
    __tablename__ = "cloud_buckets"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    bucket_url: Mapped[str] = mapped_column(String(512))
    provider: Mapped[str] = mapped_column(String(50))
    access_status: Mapped[str] = mapped_column(String(50))
    risk_level: Mapped[str] = mapped_column(String(20), default="info")


class Route(Base):
    __tablename__ = "discovered_routes"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    path_url: Mapped[str] = mapped_column(String(1024))
    category: Mapped[str] = mapped_column(String(50))
    source: Mapped[str] = mapped_column(String(50))
    risk_level: Mapped[str] = mapped_column(String(20))


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    url: Mapped[str] = mapped_column(String(1024))
    ext: Mapped[str] = mapped_column(String(8))
    archive_url: Mapped[str | None] = mapped_column(String(1100), default=None)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")


class IdentityFinding(Base):
    __tablename__ = "identity_findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    kind: Mapped[str] = mapped_column(String(30))
    value: Mapped[str] = mapped_column(String(1024))
    source: Mapped[str] = mapped_column(String(50))
    detail: Mapped[str] = mapped_column(Text, default="")
    risk_level: Mapped[str] = mapped_column(String(20), default="info")


class DnsRecordRow(Base):
    __tablename__ = "dns_records"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    rtype: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(1024))
    note: Mapped[str] = mapped_column(Text, default="")
    risk_level: Mapped[str] = mapped_column(String(20), default="info")


class DorkHitRow(Base):
    __tablename__ = "dork_hits"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    url: Mapped[str] = mapped_column(String(1024))
    dork: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(50))
    risk_level: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(255), default="")


def open_db(path: str):
    engine = create_engine(f"sqlite:///{path}")
    insp = inspect(engine)
    if insp.has_table("scans") and "source_status" not in {c["name"] for c in insp.get_columns("scans")}:
        raise RuntimeError(f"{path} was created by an older ApexRecon version. Delete it or choose another --db path.")
    Base.metadata.create_all(engine)
    _add_missing_columns(engine)
    return engine


def _add_missing_columns(engine) -> None:
    """Upgrade databases from earlier 1.x versions in place by adding any new (nullable) columns."""
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in have:
                    continue
                if not col.nullable:
                    raise RuntimeError(f"Database schema is too old to upgrade (missing {table.name}.{col.name}). "
                                       "Delete it or choose another --db path.")
                conn.exec_driver_sql(f"ALTER TABLE {table.name} ADD COLUMN {col.name} {col.type.compile(engine.dialect)}")


def save_scan(session: Session, r: ScanResult) -> int:
    target = session.scalar(select(Target).where(Target.domain_name == r.domain))
    if target is None:
        target = Target(domain_name=r.domain)
        session.add(target)
    target.wildcard_enabled = r.wildcard_enabled
    scan = Scan(target=target, started_at=r.started_at, modules=",".join(r.modules), options=",".join(r.options),
                source_status=json.dumps(r.source_status), wildcard_ips=",".join(r.wildcard_ips),
                domain_info=json.dumps(r.domain_info))
    session.add(scan)
    session.flush()
    sid = scan.id
    session.add_all(
        [Subdomain(scan_id=sid, subdomain=s.name, ip_addresses=",".join(sorted(s.resolved_ips or s.ips)),
                   sources=",".join(sorted(s.sources)), dns_status=s.dns_status, is_live=s.is_live,
                   http_status=s.http_status, server=s.server, first_cert_seen=s.first_cert_seen,
                   tags=",".join(s.tags), cname=s.cname) for s in r.subdomains]
        + [IPAsset(scan_id=sid, ip_address=i.ip, network=i.network, ip_range=i.ip_range, country=i.country,
                   open_ports=",".join(map(str, i.ports)), cdn=i.cdn, asn=i.asn, as_name=i.as_name, prefix=i.prefix,
                   services="; ".join(i.services), historical=i.historical, seen_for="; ".join(i.seen_for),
                   hostnames="; ".join(i.hostnames), risk_level=i.risk, note=i.note) for i in r.ips]
        + [CloudBucket(scan_id=sid, bucket_url=b.url, provider=b.provider, access_status=b.access_status,
                       risk_level=b.risk) for b in r.buckets]
        + [Route(scan_id=sid, path_url=x.url, category=x.category, source=x.source, risk_level=x.risk) for x in r.routes]
        + [Document(scan_id=sid, url=d.url, ext=d.ext, archive_url=d.archive_url, metadata_json=json.dumps(d.metadata))
           for d in r.documents]
        + [IdentityFinding(scan_id=sid, kind=i.kind, value=i.value, source=i.source, detail=i.detail, risk_level=i.risk)
           for i in r.identity]
        + [DnsRecordRow(scan_id=sid, rtype=d.rtype, value=d.value, note=d.note, risk_level=d.risk) for d in r.dns]
        + [DorkHitRow(scan_id=sid, url=h.url, dork=h.dork, category=h.category, risk_level=h.risk, title=h.title)
           for h in r.dork_hits]
    )
    session.commit()
    return sid
