"""Load a stored scan as plain data and render it as JSON, HTML, or PDF."""
from __future__ import annotations

import csv
import html
import io
import json
import re
from pathlib import Path

from jinja2 import Environment
from markupsafe import Markup
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import CloudBucket, DnsRecordRow, Document, DorkHitRow, IdentityFinding, IPAsset, Route, Scan, Subdomain
from .delta import compute_delta
from .models import source_failed
from .report_template import TEMPLATE
from .risk import ORDER, host_risk

_split = lambda s: [x for x in (s or "").split(",") if x]


def scan_to_dict(session: Session, scan_id: int, *, with_delta: bool = True) -> dict:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"No scan with id {scan_id}")
    q = lambda m: session.scalars(select(m).where(m.scan_id == scan_id).order_by(m.id)).all()
    subs = [{"name": s.subdomain, "ips": _split(s.ip_addresses), "sources": _split(s.sources), "dns_status": s.dns_status,
             "is_live": s.is_live, "http_status": s.http_status, "server": s.server, "first_cert_seen": s.first_cert_seen, "cname": s.cname,
             "tags": _split(s.tags), "risk": host_risk(_split(s.tags), s.dns_status)} for s in q(Subdomain)]
    d: dict = {
        "meta": {"target": scan.target.domain_name, "scan_id": scan.id, "started_at": scan.started_at.strftime("%Y-%m-%d %H:%M UTC"),
                 "modules": scan.modules, "options": scan.options, "wildcard_ips": _split(scan.wildcard_ips)},
        "source_status": json.loads(scan.source_status or "{}"),
        "subdomains": subs,
        "ips": [{"ip": i.ip_address, "network": i.network, "ip_range": i.ip_range, "country": i.country,
                 "ports": i.open_ports, "cdn": i.cdn, "asn": i.asn, "as_name": i.as_name, "prefix": i.prefix,
                 "services": [x for x in (i.services or "").split("; ") if x], "historical": bool(i.historical),
                 "seen_for": [x for x in (i.seen_for or "").split("; ") if x], "hostnames": [x for x in (i.hostnames or "").split("; ") if x],
                 "risk": i.risk_level or "info", "note": i.note or ""} for i in q(IPAsset)],
        "routes": [{"url": r.path_url, "category": r.category, "risk": r.risk_level, "source": r.source} for r in q(Route)],
        "buckets": [{"url": b.bucket_url, "provider": b.provider, "access_status": b.access_status, "risk": b.risk_level} for b in q(CloudBucket)],
        "documents": [{"url": x.url, "ext": x.ext, "archive_url": x.archive_url, "metadata": json.loads(x.metadata_json or "{}")} for x in q(Document)],
        "identity": [{"kind": i.kind, "value": i.value, "source": i.source, "detail": i.detail, "risk": i.risk_level} for i in q(IdentityFinding)],
        "dork_hits": [{"url": h.url, "dork": h.dork, "category": h.category, "risk": h.risk_level, "title": h.title} for h in q(DorkHitRow)],
        "dns": [{"rtype": r.rtype, "value": r.value, "note": r.note, "risk": r.risk_level} for r in q(DnsRecordRow)],
        "domain_info": json.loads(scan.domain_info or "{}"),
        "ai_summary": scan.ai_summary,
        "delta": None,
    }
    if with_delta:
        prev = session.scalar(select(Scan.id).where(Scan.target_id == scan.target_id, Scan.id < scan_id).order_by(Scan.id.desc()).limit(1))
        if prev:
            d["delta"] = compute_delta(session, prev, scan_id).model_dump()
    return d


def top_findings(d: dict, limit: int = 25) -> list[dict]:
    out: list[dict] = []
    for s in d["subdomains"]:
        if s["tags"] and s["dns_status"] != "wildcard":
            if "takeover-candidate" in s["tags"]:
                out.append({"risk": "high", "category": "subdomain takeover candidate", "asset": s["name"],
                            "detail": f"dangling CNAME -> {s['cname'] or '?'} (verify manually)"})
            elif s["dns_status"] == "unresolved":
                out.append({"risk": s["risk"], "category": "historical host: " + ", ".join(s["tags"]), "asset": s["name"],
                            "detail": "not resolving now (seen in certificate history)"})
            else:
                out.append({"risk": s["risk"], "category": "host: " + ", ".join(s["tags"]), "asset": s["name"],
                            "detail": "DNS lookup failed; status unknown" if s["dns_status"] == "unknown" else (s["dns_status"] or "not resolved")})
    for b in d["buckets"]:
        if b["access_status"] not in ("unchecked",) and b["risk"] != "info":
            out.append({"risk": b["risk"], "category": "cloud bucket", "asset": b["url"], "detail": b["access_status"]})
    out += [{"risk": r["risk"], "category": r["category"], "asset": r["url"], "detail": "archived URL"} for r in d["routes"] if r["risk"] in ("high", "critical")]
    out += [{"risk": i["risk"], "category": i["kind"], "asset": i["value"], "detail": i["detail"]} for i in d["identity"] if i["risk"] in ("high", "critical")]
    out += [{"risk": h["risk"], "category": "search: " + h["category"], "asset": h["url"], "detail": h["title"]} for h in d["dork_hits"] if h["risk"] == "high"]
    out += [{"risk": i["risk"], "category": "possible origin exposure", "asset": i["ip"], "detail": i["note"]}
            for i in d["ips"] if i.get("historical") and i.get("risk") in ("medium", "high", "critical")]
    out += [{"risk": r["risk"], "category": "dns: " + r["rtype"].lower(), "asset": r["value"][:80], "detail": r["note"]}
            for r in d.get("dns", []) if r["risk"] in ("medium", "high", "critical") and r["rtype"] != "CNAME"]
    for x in d["documents"]:
        m = x["metadata"]
        if m.get("paths") or m.get("unc_paths") or m.get("author") or m.get("last_modified_by"):
            out.append({"risk": "medium" if (m.get("paths") or m.get("unc_paths")) else "low", "category": "document metadata", "asset": x["url"],
                        "detail": "; ".join(f"{k}: {m[k]}" for k in ("author", "last_modified_by", "paths", "unc_paths") if m.get(k))})
    out.sort(key=lambda t: (-ORDER.index(t["risk"]), t["category"], t["asset"]))
    return out[:limit]


def md_to_html(text: str) -> Markup:
    """Tiny, safe markdown subset (headings, bullets, bold). All input is HTML-escaped first."""
    out, in_list = [], False
    for line in html.escape(text or "").splitlines():
        line = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", line)
        m = re.match(r"^(#{1,6})\s+(.*)", line)
        li = re.match(r"^\s*(?:[-*]|\d+\.)\s+(.*)", line)
        if li and not in_list:
            out.append("<ul>"); in_list = True
        if not li and in_list:
            out.append("</ul>"); in_list = False
        if m:
            lvl = min(len(m.group(1)) + 2, 6)
            out.append(f"<h{lvl}>{m.group(2)}</h{lvl}>")
        elif li:
            out.append(f"<li>{li.group(1)}</li>")
        elif line.strip():
            out.append(f"<p>{line}</p>")
    if in_list:
        out.append("</ul>")
    return Markup("\n".join(out))


def render_json(d: dict) -> str:
    return json.dumps(d, indent=2, default=str)


def ip_label(ips: list[str], cdn_by_ip: dict[str, str | None]) -> str:
    """'Cloudflare CDN (4 IPs)' when every address belongs to one CDN, otherwise the addresses themselves."""
    if not ips:
        return "-"
    cdns = {cdn_by_ip.get(ip) for ip in ips}
    if len(cdns) == 1 and None not in cdns:
        return f"{next(iter(cdns))} CDN ({len(ips)} IPs)"
    return ", ".join(ips)


def sort_hosts(hosts: list[dict]) -> list[dict]:
    """Resolving hosts first, then highest risk, then name."""
    return sorted(hosts, key=lambda s: (s["dns_status"] != "resolved", -ORDER.index(s["risk"]), s["name"]))


def render_html(d: dict) -> str:
    cdn_by_ip = {i["ip"]: i.get("cdn") for i in d["ips"]}
    live = sort_hosts([{**s, "ip_label": ip_label(s["ips"], cdn_by_ip)} for s in d["subdomains"] if s["dns_status"] != "wildcard"])
    ctx = dict(d)
    ctx["live_subdomains"] = live
    ctx["dns_issues"] = sum(1 for r in d.get("dns", []) if r["risk"] in ("medium", "high", "critical"))
    ctx["wildcard_count"] = len(d["subdomains"]) - len(live)
    ctx["buckets_unchecked"] = sum(1 for b in d["buckets"] if b["access_status"] == "unchecked")
    ctx["top"] = top_findings(d)
    ctx["ai_summary_html"] = md_to_html(d["ai_summary"]) if d["ai_summary"] else ""
    ctx["failed_sources"] = [k for k, v in d["source_status"].items() if source_failed(v)]
    if d["delta"]:
        kinds = d["delta"]["kinds"].values()
        ctx["delta_added"] = sum(len(k["added"]) for k in kinds)
        ctx["delta_removed"] = sum(len(k["removed"]) for k in kinds)
        ctx["delta_unverified"] = sum(len(k["unverified_added"]) + len(k["unverified_removed"]) for k in kinds)
    ctx["counts"] = {"hosts": len(live), "resolving": sum(1 for s in live if s["dns_status"] == "resolved"),
                     "IPs": len(d["ips"]), "notable routes": len(d["routes"]),
                     "exposed buckets": sum(1 for b in d["buckets"] if b["risk"] in ("high", "critical")),
                     "documents": len(d["documents"]), "leak indicators": sum(1 for i in d["identity"] if i["kind"] == "leak"), "DNS issues": ctx["dns_issues"],
                     "possible origin servers": sum(1 for i in d["ips"] if i.get("historical") and i.get("risk") in ("medium", "high")),
                     "high/critical": sum(1 for t in top_findings(d, 10_000) if t["risk"] in ("high", "critical"))}
    return Environment(autoescape=True).from_string(TEMPLATE).render(d=ctx)


def _live(d: dict) -> list[dict]:
    return [s for s in d["subdomains"] if s["dns_status"] == "resolved" and s["is_live"] is not False]


def render_csv(d: dict) -> str:
    """One row per host: easy to filter in a spreadsheet."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["host", "dns_status", "ips", "cname", "http_status", "server", "risk", "hints", "sources", "first_cert_seen"])
    for s in sort_hosts([s for s in d["subdomains"] if s["dns_status"] != "wildcard"]):
        w.writerow([s["name"], s["dns_status"] or "", " ".join(s["ips"]), s["cname"] or "", s["http_status"] or "", s["server"] or "",
                    s["risk"], " ".join(s["tags"]), " ".join(s["sources"]), s["first_cert_seen"] or ""])
    return buf.getvalue()


def render_targets(d: dict) -> tuple[str, str]:
    """(hosts.txt, ips.txt) for Nmap / Burp. IPs owned by a CDN are left out: scanning them tests the CDN, not the target."""
    hosts = sorted({s["name"] for s in _live(d)})
    ips = sorted({ip for s in _live(d) for ip in s["ips"]} - {i["ip"] for i in d["ips"] if i.get("cdn")})
    return "\n".join(hosts) + ("\n" if hosts else ""), "\n".join(ips) + ("\n" if ips else "")


def render_burp(d: dict) -> str:
    """Burp Suite target scope (JSON) that can be loaded via Target > Scope > Load options."""
    include = [{"enabled": True, "host": "^" + re.escape(s["name"]) + "$", "protocol": "any"} for s in sorted(_live(d), key=lambda s: s["name"])]
    return json.dumps({"target": {"scope": {"advanced_mode": True, "include": include}}}, indent=2)


def render_pdf(html_text: str, path: Path) -> None:
    try:
        from weasyprint import HTML
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("PDF export needs WeasyPrint: pip install weasyprint (see weasyprint.org for system libraries), "
                           "or export HTML and print it to PDF from a browser.") from e
    HTML(string=html_text).write_pdf(str(path))
