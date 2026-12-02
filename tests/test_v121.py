"""v1.2.1 behaviour: honest DNS/ASN failures, partial-aware delta, display fixes, urlscan fallback."""
import httpx
import respx
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from apexrecon.cli import app
from apexrecon.config import Settings
from apexrecon.db import open_db, save_scan
from apexrecon.delta import compute_delta
from apexrecon.enrich import cymru_name, enrich_ips
from apexrecon.http import HttpClient
from apexrecon.models import DnsRecord, IPRecord, ScanResult, SubdomainRecord, source_failed
from apexrecon.orchestrator import run_scan
from apexrecon.triage import DnsAnswer
from test_infra import FAST, mock_sources
from test_pipeline import mk

S = Settings(backoff_base=0, retries=1, retry_pause=0)


def test_source_failed_helper():
    assert source_failed("failed: HTTP 429") and source_failed("partial: 1 of 5 lookups failed")
    assert not source_failed("ok: 23 hostnames") and not source_failed("skipped: no key") and not source_failed("unchecked: 172")


# ------------------------------------------------------------- ASN / enrichment health lines
class AsnDns:
    """A resolver whose ASN lookup times out for one address and works for the other."""
    async def lookup(self, name, rtype):
        if name == cymru_name("203.0.113.11"):
            return DnsAnswer([], "error", "Timeout")
        if name == cymru_name("203.0.113.10"):
            return DnsAnswer(["64496 | 203.0.113.0/24 | US | arin | x"], "ok")
        if name == "AS64496.asn.cymru.com":
            return DnsAnswer(["64496 | US | arin | x | EXAMPLE-AS"], "ok")
        return DnsAnswer([], "nodata")


@respx.mock
async def test_asn_failures_are_reported_not_silent():
    scan = ScanResult(domain="example.com", ips=[IPRecord(ip="203.0.113.10"), IPRecord(ip="203.0.113.11")])
    respx.get(url__regex=r"https://rdap\.org/ip/.*").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r"https://internetdb\.shodan\.io/.*").mock(return_value=httpx.Response(404))
    async with HttpClient(S) as http:
        await enrich_ips(scan, http, S, resolver=AsnDns())
    st = scan.source_status
    assert st["asn-lookup"].startswith("partial: 1 of 2 ASN lookups failed") and "11.113.0.203.origin.asn.cymru.com" in st["asn-lookup"]
    assert st["rdap-ip"] == "ok: 2 of 2 addresses" and st["internetdb"] == "ok: 2 of 2 addresses"
    assert scan.ips[0].asn == "64496" and scan.ips[1].asn is None                    # the good one is kept, the failed one is empty


@respx.mock
async def test_enrichment_status_for_disabled_dns_rdap_errors_and_cdn_only():
    scan = ScanResult(domain="example.com", ips=[IPRecord(ip="104.21.17.3")])
    respx.get("https://rdap.org/ip/104.21.17.3").mock(return_value=httpx.Response(200, json={"name": "CLOUDFLARENET"}))
    async with HttpClient(S) as http:
        await enrich_ips(scan, http, S, resolver=None)
    assert scan.source_status["asn-lookup"] == "skipped: DNS resolution is disabled"
    assert scan.source_status["ip-exposure"].startswith("skipped: every address is behind a CDN")
    bad = ScanResult(domain="example.com", ips=[IPRecord(ip="203.0.113.10")])
    respx.get("https://rdap.org/ip/203.0.113.10").mock(return_value=httpx.Response(500))
    respx.get("https://internetdb.shodan.io/203.0.113.10").mock(return_value=httpx.Response(404))
    async with HttpClient(S) as http:
        await enrich_ips(bad, http, S, resolver=None)
    assert bad.source_status["rdap-ip"].startswith("partial: 1 of 1 RDAP lookups failed")


# ------------------------------------------------------------- delta: partial results and unknown DNS
def test_delta_treats_partial_sources_as_unreliable_and_ignores_unknown_dns(tmp_path):
    s = Session(open_db(str(tmp_path / "d.db")))
    old = mk([("a.example.com", ["crt.sh"])], status={"crt.sh": "ok: 1", "dns-audit": "partial: 1 of 5 record lookups failed (NS)"})
    new = mk([("a.example.com", ["crt.sh"])], status={"crt.sh": "ok: 1", "dns-audit": "ok: 2 records, 0 issues"})
    new.dns = [DnsRecord(rtype="NS", value="ns1.host.net")]
    old.dns = [DnsRecord(rtype="NS", value="(lookup failed)", note="could not verify")]
    old.subdomains[0].dns_status, new.subdomains[0].dns_status = "unknown", "resolved"
    rep = compute_delta(s, save_scan(s, old), save_scan(s, new))
    assert rep.kinds["dns"].unverified_added == ["NS: ns1.host.net"] and rep.kinds["dns"].added == []   # old audit was partial
    assert rep.changed == [] and "dns-audit failed in scan #1" in " ".join(rep.warnings)                  # unknown -> resolved is not a change


# ------------------------------------------------------------- CLI display
def result_with_unknown() -> ScanResult:
    r = ScanResult(domain="client.example.com", modules=["infra"],
                   source_status={"crt.sh": "ok: 3 hostnames", "dns-resolution": "partial: 1 of 3 hostname lookups failed. Affected hosts are marked 'unknown'; re-run to complete"},
                   subdomains=[SubdomainRecord(name="beta-admin.client.example.com", dns_status="unknown", tags=["admin-panel"], sources={"crt.sh"}),
                               SubdomainRecord(name="www.client.example.com", dns_status="resolved", resolved_ips={"203.0.113.5"}),
                               SubdomainRecord(name="old.client.example.com", dns_status="unresolved")],
                   dns=[DnsRecord(rtype="SPF", value="(none)", risk="medium", note="word " * 60),
                        DnsRecord(rtype="DMARC", value="(lookup failed)", risk="info", note="could not verify")])
    return r


def run_cli(tmp_path, monkeypatch, columns):
    import apexrecon.cli as cli
    res = result_with_unknown()
    async def fake(*a, on_event=None, **k):
        return res
    monkeypatch.setattr(cli, "run_scan", fake)
    return CliRunner().invoke(app, ["scan", "-t", "client.example.com", "--db", str(tmp_path / "c.db")], env={"COLUMNS": str(columns)}).output


def test_cli_shows_unknown_partial_and_never_wraps_hostnames(tmp_path, monkeypatch):
    out = run_cli(tmp_path, monkeypatch, 100)                                   # a narrow terminal
    for word in ("beta-admin.client.example.com", "www.client.example.com", "resolved", "unresolved", "unknown", "admin-panel", "203.0.113.5"):
        assert word in out, word                                               # nothing is split across lines
    assert "1 unknown (DNS lookup failed)" in out                              # the summary explains what unknown means
    assert "1 checks unknown (lookup failed)" in out.replace("\n", " ")        # unknown DNS checks are never hidden in "0 issues"
    assert "partial: 1 of 3 hostname lookups failed" in out.replace("\n", " ").replace("│", "")
    assert "failed or only partly worked (dns-resolution)" in out.replace("\n", " ")
    assert "HTTP" not in out.split("Top findings")[0].split("Hosts of")[1]      # no HTTP column without probe data


def test_cli_long_hostname_is_never_wrapped(tmp_path, monkeypatch):
    import apexrecon.cli as cli
    res = result_with_unknown()
    res.subdomains[0].name = "a-rather-long-subdomain-name.client.example.com"
    async def fake(*a, on_event=None, **k):
        return res
    monkeypatch.setattr(cli, "run_scan", fake)
    out = CliRunner().invoke(app, ["scan", "-t", "client.example.com", "--db", str(tmp_path / "l.db")], env={"COLUMNS": "100"}).output
    assert "a-rather-long-subdomain-name.client.example.com" in out


def test_cli_detail_is_shortened_at_a_word_boundary(tmp_path, monkeypatch):
    out = run_cli(tmp_path, monkeypatch, 200)
    assert "word..." in out and "wor..." not in out and "word wo..." not in out


# ------------------------------------------------------------- urlscan fallback
URLSCAN = "https://urlscan.io/api/v1/search/"


@respx.mock
async def test_urlscan_falls_back_to_exact_page_domain_when_first_query_is_empty():
    mock_sources(respx.mock)
    def reply(request):
        q = request.url.params["q"]
        if q.startswith("domain:"):
            return httpx.Response(200, json={"results": []})
        return httpx.Response(200, json={"results": [{"page": {"domain": "shop.example.com"}}]})
    respx.mock.get(URLSCAN).mock(side_effect=reply)
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    assert res.source_status["urlscan"] == "ok: 1 hostnames (1 scan results returned)" and "shop.example.com" in [s.name for s in res.subdomains]


@respx.mock
async def test_urlscan_fallback_error_does_not_fail_the_source():
    mock_sources(respx.mock)
    def reply(request):
        if request.url.params["q"].startswith("domain:"):
            return httpx.Response(200, json={"results": []})
        return httpx.Response(400, json={"message": "bad query"})
    respx.mock.get(URLSCAN).mock(side_effect=reply)
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    assert res.source_status["urlscan"] == "ok: 0 hostnames (0 scan results returned)"
