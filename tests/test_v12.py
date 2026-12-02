import io
import json
from datetime import date

import httpx
import respx
from pypdf import PdfWriter
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from apexrecon.cli import app
from apexrecon.config import Settings
from apexrecon.db import open_db, save_scan
from apexrecon.delta import compute_delta
from apexrecon.dnsaudit import audit_dns, dmarc_record, spf_record, takeover_service
from apexrecon.enrich import cymru_name, enrich_ips
from apexrecon.export import (ip_label, render_burp, render_csv, render_html, render_targets, scan_to_dict, sort_hosts,
                              top_findings)
from apexrecon.http import HttpClient
from apexrecon.metadata import extract_metadata
from apexrecon.models import DnsRecord, IPRecord, ScanResult, SubdomainRecord
from apexrecon.orchestrator import flag_new_certs, run_scan
from apexrecon.risk import host_risk
from test_infra import FAST, mock_sources

CDX = "https://web.archive.org/cdx/search/cdx"
S = Settings(backoff_base=0, retries=1, dork_delay=0, retry_pause=0)


class FakeDns:
    """Deterministic DNS with record types, so triage, the DNS audit and ASN lookups can run offline."""
    def __init__(self, a=None, txt=None, cnames=None, rec=None):
        self.a, self.txt, self.cnames, self.rec = a or {}, txt or {}, cnames or {}, rec or {}

    async def resolve(self, name):
        return self.a.get(name, set())

    async def query(self, name, rtype):
        if rtype == "TXT":
            return self.txt.get(name, [])
        return self.rec.get((name, rtype), [])

    async def cname(self, name):
        return self.cnames.get(name)


# ------------------------------------------------------------- Pydantic validation of third-party payloads
@respx.mock
async def test_malformed_api_payload_is_a_clean_source_failure():
    mock_sources(respx.mock)
    respx.mock.get("https://crt.sh/").mock(return_value=httpx.Response(200, json={"error": "rate limited"}))   # dict, not a list
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    assert "unexpected response format" in res.source_status["crt.sh"] and res.source_status["crt.sh"].startswith("failed")
    assert "api.example.com" in [s.name for s in res.subdomains]                 # other sources unaffected


@respx.mock
async def test_null_and_missing_fields_are_tolerated():
    mock_sources(respx.mock)
    respx.mock.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=[{"name_value": None}, {"name_value": "ok.example.com", "extra": 1}, {}]))
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    assert res.source_status["crt.sh"].startswith("ok") and "ok.example.com" in [s.name for s in res.subdomains]


# ------------------------------------------------------------- Wayback targeted queries
@respx.mock
async def test_wayback_asks_the_server_for_interesting_urls_and_hosts_separately():
    route = respx.get(CDX).mock(return_value=httpx.Response(200, json=[["original", "statuscode"], ["https://api.example.com/api/v2/x", "200"]]))
    res = await run_scan("example.com", ["web"], S, resolve=False)
    assert route.call_count == 2
    first, second = (c.request.url.params for c in route.calls)
    assert any("admin" in f and "backup" in f for f in first.get_list("filter")) and first["collapse"] == "urlkey"
    assert second["collapse"] == "urlkey:36" and not any("admin" in f for f in second.get_list("filter"))
    assert [r.url for r in res.routes] == ["https://api.example.com/api/v2/x"]


# ------------------------------------------------------------- DNS and email audit
def test_spf_dmarc_policy_quality():
    assert spf_record([], "x")[0].risk == "medium"
    assert spf_record(["v=spf1 +all"], "x")[0].risk == "high"
    assert spf_record(["v=spf1 all"], "x")[0].risk == "high"
    assert spf_record(["v=spf1 include:_spf.google.com ?all"], "x")[0].risk == "medium"
    assert spf_record(["v=spf1 include:a ~all"], "x")[0].risk == "low"
    assert spf_record(["v=spf1 include:a -all"], "x")[0].risk == "info"
    assert spf_record(["v=spf1 -all", "v=spf1 +all"], "x")[0].risk == "medium"
    assert dmarc_record([])[0].risk == "medium" and dmarc_record(["v=DMARC1; p=none"])[0].risk == "medium"
    assert dmarc_record(["v=DMARC1; p=reject; rua=mailto:a@b.c"])[0].risk == "info"


def test_takeover_service_matching():
    assert takeover_service("acme.github.io") == "GitHub Pages" and takeover_service("x.s3-website-us-east-1.amazonaws.com") == "Amazon S3 website"
    assert takeover_service("evilgithub.io") is None and takeover_service("example.net") is None


async def test_dns_audit_findings_and_takeover_candidates():
    scan = ScanResult(domain="example.com", subdomains=[
        SubdomainRecord(name="docs.example.com", dns_status="unresolved"),      # dangling CNAME to a claimable service
        SubdomainRecord(name="old.example.com", dns_status="unresolved"),       # dangling CNAME to nothing in particular
        SubdomainRecord(name="live.example.com", dns_status="unresolved"),      # CNAME target still resolves
        SubdomainRecord(name="www.example.com", dns_status="resolved", resolved_ips={"203.0.113.1"}),
        SubdomainRecord(name="none.example.com", dns_status="unresolved")])     # no CNAME at all
    dns = FakeDns(a={"x.cdn.example.net": {"203.0.113.9"}},
                  txt={"example.com": ["v=spf1 +all"]},
                  cnames={"docs.example.com": "acme.github.io", "old.example.com": "gone.example.net", "live.example.com": "x.cdn.example.net"},
                  rec={("example.com", "NS"): ["ns1.host.net"]})
    await audit_dns(scan, dns)
    by = {(r.rtype, r.value): r for r in scan.dns}
    assert by[("SPF", "v=spf1 +all")].risk == "high" and by[("DMARC", "(none)")].risk == "medium" and by[("CAA", "(none)")].risk == "low"
    assert ("MX", "(none)") in by and ("NS", "ns1.host.net") in by
    docs = by[("CNAME", "docs.example.com -> acme.github.io")]
    assert docs.risk == "high" and "GitHub Pages" in docs.note
    assert by[("CNAME", "old.example.com -> gone.example.net")].risk == "medium"
    assert not any("live.example.com" in r.value for r in scan.dns) and not any("none.example.com" in r.value for r in scan.dns)
    tags = {s.name: s.tags for s in scan.subdomains}
    assert tags["docs.example.com"] == ["takeover-candidate"] and tags["old.example.com"] == []
    assert scan.source_status["dns-audit"].startswith("ok") and next(s for s in scan.subdomains if s.name == "docs.example.com").cname == "acme.github.io"
    assert host_risk(["takeover-candidate"], "unresolved") == "high"


# ------------------------------------------------------------- IP enrichment: ASN, CDN, Shodan, Censys
def test_cymru_names():
    assert cymru_name("203.0.113.10") == "10.113.0.203.origin.asn.cymru.com"
    assert cymru_name("2606:4700::1").endswith(".origin6.asn.cymru.com") and cymru_name("2606:4700::1").startswith("1.0.0.0.")


@respx.mock
async def test_enrichment_asn_cdn_and_keyed_sources():
    scan = ScanResult(domain="example.com", ips=[IPRecord(ip="104.21.17.3"), IPRecord(ip="203.0.113.10")])
    dns = FakeDns(txt={
        cymru_name("104.21.17.3"): ["13335 | 104.16.0.0/12 | US | arin | 2014-03-28"], "AS13335.asn.cymru.com": ["13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"],
        cymru_name("203.0.113.10"): ["64496 | 203.0.113.0/24 | NP | apnic | 2010-01-01"], "AS64496.asn.cymru.com": ["64496 | NP | apnic | 2010-01-01 | EXAMPLE-ISP, NP"]})
    respx.get("https://rdap.org/ip/104.21.17.3").mock(return_value=httpx.Response(404))
    respx.get("https://rdap.org/ip/203.0.113.10").mock(return_value=httpx.Response(200, json={"name": "EXAMPLE-NET", "country": None}))
    idb = respx.get(url__regex=r"https://internetdb\.shodan\.io/.*").mock(return_value=httpx.Response(200, json={"ports": [22, 443]}))
    respx.get("https://api.shodan.io/shodan/host/203.0.113.10").mock(return_value=httpx.Response(200, json={
        "ports": [443, 8080], "data": [{"port": 443, "product": "nginx", "version": "1.18.0"}, {"port": 8080}]}))
    censys = respx.get("https://api.platform.censys.io/v3/global/asset/host/203.0.113.10").mock(return_value=httpx.Response(200, json={
        "result": {"resource": {"ip": "203.0.113.10", "services": [
            {"port": 22, "protocol": "SSH", "transport_protocol": "tcp", "software": [{"product": "OpenSSH", "version": "9.2"}]}]}}}))
    s = Settings(backoff_base=0, retries=1, shodan_key="k", censys_key="pat-token")
    async with HttpClient(s) as http:
        await enrich_ips(scan, http, s, resolver=dns)
    cf, origin = scan.ips
    assert (cf.asn, cf.as_name, cf.cdn, cf.country) == ("13335", "CLOUDFLARENET, US", "Cloudflare", "US") and cf.ports == []
    assert (origin.asn, origin.as_name, origin.network, origin.country, origin.cdn) == ("64496", "EXAMPLE-ISP, NP", "EXAMPLE-NET", "NP", None)
    assert origin.ports == [22, 443, 8080] and origin.services == ["22/OpenSSH", "443/nginx 1.18.0"]
    assert idb.call_count == 1 and "203.0.113.10" in str(idb.calls[0].request.url)        # CDN IPs are never port-checked
    sent = censys.calls[0].request
    assert sent.headers["authorization"] == "Bearer pat-token" and "host.v1" in sent.headers["accept"]   # one token, Bearer auth


# ------------------------------------------------------------- identity, metadata, documents
@respx.mock
async def test_identity_handles_hibp_and_masking():
    respx.get("https://api.github.com/search/code").mock(return_value=httpx.Response(200, json={"items": [
        {"html_url": "https://github.com/dev1/r/blob/x/a.py", "path": "a.py", "repository": {"full_name": "dev1/r", "owner": {"login": "dev1"}},
         "text_matches": [{"fragment": "k = 'AKIAABCDEFGHIJKLMNOP'"}]},
        {"html_url": "https://github.com/dev1/r2/blob/x/b.py", "path": "b.py", "repository": {"full_name": "dev1/r2", "owner": {"login": "dev1"}}, "text_matches": None}]}))
    respx.get("https://haveibeenpwned.com/api/v3/breacheddomain/example.com").mock(return_value=httpx.Response(200, json={"a": ["Adobe", "LinkedIn"], "b": ["Adobe"]}))
    res = await run_scan("example.com", ["identity"], Settings(github_token="t", hibp_key="h", backoff_base=0, retries=1), resolve=False)
    kinds = [i.kind for i in res.identity]
    assert kinds.count("developer-handle") == 1 and "leak" in kinds and "breach-exposure" in kinds
    breach = next(i for i in res.identity if i.kind == "breach-exposure")
    assert "2 addresses" in breach.value and "Adobe, LinkedIn" in breach.detail and "@" not in breach.value
    assert "AKIAABCDEFGHIJKLMNOP" not in json.dumps([i.model_dump() for i in res.identity])
    assert res.source_status["hunter"].startswith("skipped")


def test_metadata_unc_paths_and_os_account_names():
    w = PdfWriter(); w.add_blank_page(100, 100)
    w.add_metadata({"/Author": "A", "/Creator": r"C:\Users\jdoe\Desktop\r.doc \\printsrv01\HP-4000 \\fileserver\finance\q3.xlsx", "/Producer": "/home/asmith/x.odt"})
    buf = io.BytesIO(); w.write(buf)
    m = extract_metadata("pdf", buf.getvalue())
    assert "printsrv01" in m["unc_paths"] and "fileserver" in m["unc_paths"]
    assert m["path_users"] == "asmith; jdoe" and "Users" in m["paths"]


@respx.mock
async def test_documents_discovered_through_search_api_too():
    respx.get(CDX).mock(return_value=httpx.Response(200, text=""))
    respx.post("https://google.serper.dev/search").mock(return_value=httpx.Response(200, json={"organic": [
        {"link": "https://www.example.com/files/annual.pdf", "title": "x"}, {"link": "https://other.org/a.pdf", "title": "y"},
        {"link": "https://www.example.com/page.html", "title": "z"}]}))
    res = await run_scan("example.com", ["docs"], Settings(serper_key="k", backoff_base=0, retries=1, dork_delay=0, retry_pause=0), resolve=False)
    assert [d.url for d in res.documents] == ["https://www.example.com/files/annual.pdf"] and res.source_status["search-docs"].startswith("ok")
    assert (await run_scan("example.com", ["docs"], S, resolve=False)).source_status["search-docs"].startswith("skipped")


# ------------------------------------------------------------- orchestrator: full pipeline offline, events, new certs
@respx.mock
async def test_full_pipeline_with_triage_dns_audit_asn_and_progress_events():
    mock_sources(respx.mock)
    respx.get(url__regex=r"https://internetdb\.shodan\.io/.*").mock(return_value=httpx.Response(404))
    dns = FakeDns(a={n: {"203.0.113.10"} for n in ("www.example.com", "api.example.com")},
                  txt={"example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=reject"], cymru_name("203.0.113.10"): ["64496 | 203.0.113.0/24 | US | arin | x"],
                       "AS64496.asn.cymru.com": ["64496 | US | arin | x | EXAMPLE-AS"]},
                  rec={("example.com", "CAA"): ['0 issue "letsencrypt.org"'], ("example.com", "MX"): ["10 mail.example.com"]})
    events = []
    res = await run_scan("example.com", ["infra"], FAST, resolver=dns, on_event=lambda k, n: events.append((k, n)))
    assert events == [("module", "infra"), ("stage", "triage"), ("stage", "dns-audit"), ("stage", "enrich")]
    assert {s.name for s in res.subdomains if s.dns_status == "resolved"} == {"www.example.com", "api.example.com"}
    assert res.ips[0].asn == "64496" and res.ips[0].network == "TEST-NET-3" and res.ips[0].country == "US"
    assert not any(r.risk in ("medium", "high") for r in res.dns) and res.source_status["dns-audit"] == "ok: 4 records, 0 issues"


def test_new_certificates_are_flagged():
    scan = ScanResult(domain="example.com", subdomains=[SubdomainRecord(name="new.example.com", first_cert_seen="2026-10-25"),
                                                        SubdomainRecord(name="old.example.com", first_cert_seen="2024-01-01"),
                                                        SubdomainRecord(name="none.example.com")])
    flag_new_certs(scan, today=date(2026, 11, 4))
    assert {s.name: s.tags for s in scan.subdomains} == {"new.example.com": ["new-cert"], "old.example.com": [], "none.example.com": []}


# ------------------------------------------------------------- exports and report
def sample_result() -> ScanResult:
    r = ScanResult(domain="example.com", modules=["infra"], source_status={"dns-audit": "ok: 3 records, 1 issues"},
                   domain_info={"registrar": "Example Registrar", "expires": "2027-01-01"},
                   subdomains=[SubdomainRecord(name="www.example.com", resolved_ips={"104.21.17.3", "172.67.1.1"}, dns_status="resolved"),
                               SubdomainRecord(name="app.example.com", resolved_ips={"203.0.113.10"}, dns_status="resolved", tags=["dev-staging"]),
                               SubdomainRecord(name="dead.example.com", dns_status="unresolved"),
                               SubdomainRecord(name="ghost.example.com", resolved_ips={"198.51.100.7"}, dns_status="wildcard")],
                   ips=[IPRecord(ip="104.21.17.3", cdn="Cloudflare"), IPRecord(ip="172.67.1.1", cdn="Cloudflare"),
                        IPRecord(ip="203.0.113.10", asn="64496", as_name="EXAMPLE-ISP", services=["443/nginx 1.18"])],
                   dns=[DnsRecord(rtype="SPF", value="v=spf1 +all", risk="high", note="<script>alert(1)</script> anyone can send"),
                        DnsRecord(rtype="NS", value="ns1.host.net")])
    return r


def test_exports_hosts_targets_burp_and_report(tmp_path):
    s = Session(open_db(str(tmp_path / "e.db")))
    d = scan_to_dict(s, save_scan(s, sample_result()))
    assert [h["name"] for h in sort_hosts(d["subdomains"])][:2] == ["app.example.com", "www.example.com"]       # resolving + riskier first
    rows = render_csv(d).splitlines()
    assert rows[0].startswith("host,dns_status") and len(rows) == 4 and not any("ghost" in r for r in rows)
    hosts, ips = render_targets(d)
    assert hosts.splitlines() == ["app.example.com", "www.example.com"] and ips.splitlines() == ["203.0.113.10"]      # no CDN IPs, no wildcard, no unresolved
    burp = json.loads(render_burp(d))["target"]["scope"]["include"]
    assert [b["host"] for b in burp] == [r"^app\.example\.com$", r"^www\.example\.com$"]
    assert ip_label(["104.21.17.3", "172.67.1.1"], {"104.21.17.3": "Cloudflare", "172.67.1.1": "Cloudflare"}) == "Cloudflare CDN (2 IPs)"
    html = render_html(d)
    assert "Domain registration" in html and "Example Registrar" in html and "DNS and email security" in html
    assert "Cloudflare CDN (2 IPs)" in html and "AS64496" in html and "443/nginx 1.18" in html
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert any(t["category"] == "dns: spf" and t["risk"] == "high" for t in top_findings(d))


def test_cli_export_targets_csv_burp(tmp_path):
    db = str(tmp_path / "c.db")
    with Session(open_db(db)) as s:
        save_scan(s, sample_result())
    r, base = CliRunner(), tmp_path / "t"
    out = r.invoke(app, ["export", "--scan-id", "1", "-f", "targets", "-o", str(base), "--db", db]).output
    assert (tmp_path / "t-hosts.txt").read_text() == "app.example.com\nwww.example.com\n" and (tmp_path / "t-ips.txt").read_text() == "203.0.113.10\n"
    assert "CDN addresses excluded" in out
    assert r.invoke(app, ["export", "--scan-id", "1", "-f", "csv", "-o", str(tmp_path / "h.csv"), "--db", db]).exit_code == 0
    assert r.invoke(app, ["export", "--scan-id", "1", "-f", "burp", "-o", str(tmp_path / "b.json"), "--db", db]).exit_code == 0
    assert json.loads((tmp_path / "b.json").read_text())["target"]["scope"]["advanced_mode"] is True
    assert r.invoke(app, ["export", "--scan-id", "1", "-f", "xml", "--db", db]).exit_code != 0


def test_cli_scan_shows_progress_cdn_label_and_sorted_hosts(tmp_path, monkeypatch):
    import apexrecon.cli as cli
    res = sample_result()
    async def fake(*a, on_event=None, **k):
        for m in ("infra", "triage"):
            on_event("module", m)
        return res
    monkeypatch.setattr(cli, "run_scan", fake)
    out = CliRunner().invoke(app, ["scan", "-t", "example.com", "-m", "infra", "--db", str(tmp_path / "s.db")], env={"COLUMNS": "200"}).output
    assert "Cloudflare CDN (2 IPs)" in out and "AS64496 EXAMPLE-ISP" in out and "443/nginx 1.18" in out and out.index("app.example.com") < out.index("dead.example.com")
    assert "DNS records audited" in out and "1 issues" in out


# ------------------------------------------------------------- delta, upgrade
def test_delta_ignores_failed_sources_that_never_contributed_and_tracks_dns(tmp_path):
    s = Session(open_db(str(tmp_path / "d.db")))
    a = sample_result(); a.source_status = {"otx": "failed: HTTP 429", "crt.sh": "ok: 1", "dns-audit": "ok: 2 records, 1 issues"}
    b = sample_result(); b.source_status = {"otx": "failed: HTTP 429", "crt.sh": "ok: 1", "dns-audit": "ok: 2 records, 1 issues"}
    b.dns = [DnsRecord(rtype="NS", value="ns2.newhost.net")]
    for r in (a, b):
        for sub in r.subdomains:
            sub.sources = {"crt.sh"}
    rep = compute_delta(s, save_scan(s, a), save_scan(s, b))
    assert rep.warnings == []                                           # otx never found anything, so no noisy warning
    assert rep.kinds["dns"].added == ["NS: ns2.newhost.net"] and sorted(rep.kinds["dns"].removed) == ["NS: ns1.host.net", "SPF: v=spf1 +all"]


def test_v1_1_database_is_upgraded_in_place(tmp_path):
    path = str(tmp_path / "v11.db")
    engine = open_db(path)
    with engine.begin() as c:
        for table, col in (("subdomains", "cname"), ("ip_assets", "asn"), ("ip_assets", "as_name"), ("ip_assets", "prefix"),
                           ("ip_assets", "services"), ("scans", "domain_info")):
            c.exec_driver_sql(f"ALTER TABLE {table} DROP COLUMN {col}")          # simulate a v1.1 database
        c.exec_driver_sql("DROP TABLE dns_records")
    s = Session(open_db(path))
    sid = save_scan(s, sample_result())
    d = scan_to_dict(s, sid)
    assert d["domain_info"]["registrar"] == "Example Registrar" and d["dns"][0]["rtype"] == "SPF" and d["ips"][2]["services"] == ["443/nginx 1.18"]
