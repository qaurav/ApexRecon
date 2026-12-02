"""Temporal delta engine: compare two stored scans of the same target.

Delta_Added = S_new \\ S_old | Delta_Removed = S_old \\ S_new | Delta_Unchanged = S_new & S_old

SOURCE-FAILURE AWARENESS: a missing asset only means "removed" if the source that used to find it actually
worked this time, and a new asset only means "added" if its source worked last time. Otherwise the change is
reported as UNVERIFIED instead of being presented as real.
"""
from __future__ import annotations

import json

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import source_failed
from .db import CloudBucket, DnsRecordRow, Document, DorkHitRow, IdentityFinding, Route, Scan, Subdomain, Target

# which data sources each asset kind depends on (subdomains are checked per asset, using stored sources)
_KIND_SOURCES = {
    "routes": {"wayback"},
    "documents": {"wayback-docs"},
    "buckets": {"cloud-buckets"},
    "identity": {"github", "hunter", "wayback-docs"},
    "dork_hits": {"serper", "search-api"},
    "dns": {"dns-audit"},
}
_DORK_STATUS_KEYS = {"serper", "search-api"}


class KindDelta(BaseModel):
    added: list[str] = Field(default_factory=list)                # confirmed new
    removed: list[str] = Field(default_factory=list)              # confirmed gone
    unverified_added: list[str] = Field(default_factory=list)     # may only look new: its source failed last time
    unverified_removed: list[str] = Field(default_factory=list)   # may only look gone: its source failed this time
    unchanged: int = 0


class Change(BaseModel):
    asset: str
    field: str
    old: str
    new: str


class DeltaReport(BaseModel):
    target: str
    old_scan: int
    new_scan: int
    modules_differ: bool = False
    failed_old: list[str] = Field(default_factory=list)
    failed_new: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    kinds: dict[str, KindDelta] = Field(default_factory=dict)
    changed: list[Change] = Field(default_factory=list)

    @property
    def total_added(self) -> int:
        return sum(len(k.added) for k in self.kinds.values())

    @property
    def total_removed(self) -> int:
        return sum(len(k.removed) for k in self.kinds.values())

    @property
    def total_unverified(self) -> int:
        return sum(len(k.unverified_added) + len(k.unverified_removed) for k in self.kinds.values())


def _failed(scan: Scan) -> set[str]:
    status = json.loads(scan.source_status or "{}")
    failed = {name for name, text in status.items() if source_failed(text)}
    if failed & _DORK_STATUS_KEYS:
        failed.add("dork")          # hosts found by search dorks are stored with source "dork"
    return failed


def _split(text: str) -> set[str]:
    return {x for x in (text or "").split(",") if x}


def _subdomains(session: Session, scan_id: int) -> dict[str, set[str]]:
    rows = session.scalars(select(Subdomain).where(Subdomain.scan_id == scan_id))
    return {s.subdomain: _split(s.sources) for s in rows if s.dns_status != "wildcard"}


def _sets(session: Session, scan_id: int) -> dict[str, set[str]]:
    q = lambda model: session.scalars(select(model).where(model.scan_id == scan_id)).all()
    return {
        "routes": {r.path_url for r in q(Route)},
        # unchecked candidates are guesses, not assets
        "buckets": {b.bucket_url for b in q(CloudBucket) if b.access_status != "unchecked"},
        "documents": {d.url for d in q(Document)},
        "identity": {f"{i.kind}: {i.value}" for i in q(IdentityFinding)},
        "dork_hits": {h.url for h in q(DorkHitRow)},
        "dns": {f"{d.rtype}: {d.value}" for d in q(DnsRecordRow) if d.value not in ("(none)", "(lookup failed)")},
    }


def _only_failed(sources: set[str], failed: set[str]) -> bool:
    """True if every source that reported this asset was a failed source in the other scan."""
    return bool(sources) and sources <= failed


def compute_delta(session: Session, old_id: int, new_id: int) -> DeltaReport:
    old, new = session.get(Scan, old_id), session.get(Scan, new_id)
    if old is None or new is None:
        raise ValueError("Scan not found")
    if old.target_id != new.target_id:
        raise ValueError("Scans belong to different targets")
    f_old, f_new = _failed(old), _failed(new)
    rep = DeltaReport(
        target=new.target.domain_name, old_scan=old_id, new_scan=new_id,
        modules_differ=_split(old.modules) != _split(new.modules),
        failed_old=sorted(f_old - {"dork"}), failed_new=sorted(f_new - {"dork"}),
    )
    # subdomains: judged per asset using the sources that reported it
    o, n = _subdomains(session, old_id), _subdomains(session, new_id)
    # A failed source only matters if it contributes assets: warn when it found something in the other scan,
    # or always for sources that feed non-host asset kinds.
    kind_sources = set().union(*_KIND_SOURCES.values())
    seen_new, seen_old = set().union(*n.values()) if n else set(), set().union(*o.values()) if o else set()
    rep.warnings = ([f"{s} failed in scan #{old_id}: assets only it could find are reported as unverified"
                     for s in rep.failed_old if s in seen_new or s in kind_sources]
                    + [f"{s} failed in scan #{new_id}: assets only it could find are reported as unverified"
                       for s in rep.failed_new if s in seen_old or s in kind_sources])
    added, removed = sorted(set(n) - set(o)), sorted(set(o) - set(n))
    rep.kinds["subdomains"] = KindDelta(
        added=[a for a in added if not _only_failed(n[a], f_old)],
        unverified_added=[a for a in added if _only_failed(n[a], f_old)],
        removed=[r for r in removed if not _only_failed(o[r], f_new)],
        unverified_removed=[r for r in removed if _only_failed(o[r], f_new)],
        unchanged=len(set(o) & set(n)),
    )

    # other kinds: judged by the kind's data sources
    s_old, s_new = _sets(session, old_id), _sets(session, new_id)
    for kind, sources in _KIND_SOURCES.items():
        add, rem = sorted(s_new[kind] - s_old[kind]), sorted(s_old[kind] - s_new[kind])
        old_bad, new_bad = bool(sources & f_old), bool(sources & f_new)
        rep.kinds[kind] = KindDelta(
            added=[] if old_bad else add, unverified_added=add if old_bad else [],
            removed=[] if new_bad else rem, unverified_removed=rem if new_bad else [],
            unchanged=len(s_new[kind] & s_old[kind]),
        )

    rows = lambda sid: {s.subdomain: s for s in session.scalars(select(Subdomain).where(Subdomain.scan_id == sid))
                        if s.dns_status != "wildcard"}
    r_old, r_new = rows(old_id), rows(new_id)
    for name in sorted(set(r_old) & set(r_new)):
        for fld in ("ip_addresses", "dns_status", "http_status"):
            a, b = getattr(r_old[name], fld), getattr(r_new[name], fld)
            if "unknown" in (a, b):
                continue                                          # a failed DNS lookup is not a change
            if a != b and a is not None and b is not None:      # ignore fields one scan never measured
                rep.changed.append(Change(asset=name, field=fld, old=str(a), new=str(b)))
    return rep


def latest_two(session: Session, domain: str) -> tuple[int, int] | None:
    ids = session.scalars(select(Scan.id).join(Target).where(Target.domain_name == domain)
                          .order_by(Scan.id.desc()).limit(2)).all()
    return (ids[1], ids[0]) if len(ids) == 2 else None
