"""v1.3 behaviour: free search provider (Serper), keyless GitHub fallback, historical origin candidates, Gemini fallback."""
import httpx
import pytest
import respx
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from apexrecon.ai import LLMError, summarize
from apexrecon.cli import app
from apexrecon.config import GEMINI_DEFAULT_MODELS, Settings
from apexrecon.db import open_db, save_scan
from apexrecon.enrich import classify_origin
from apexrecon.export import render_html, scan_to_dict, top_findings
from apexrecon.models import IPRecord, ScanResult, SubdomainRecord
from apexrecon.modules.dorks import dorks_for, search_provider
from apexrecon.orchestrator import historical_addresses, run_scan
from test_infra import mock_sources
from test_v12 import FakeDns, sample_result

CDX = "https://web.archive.org/cdx/search/cdx"
SERPER = "https://google.serper.dev/search"
S = Settings(backoff_base=0, retries=1, dork_delay=0, retry_pause=0)


# ------------------------------------------------------------- Serper: the free Google-results search provider
def test_serper_is_the_only_search_provider_and_env_names(monkeypatch):
    assert search_provider(Settings()) is None and search_provider(Settings(serper_key="s")) == "serper"
    for var in ("APEXRECON_SERPER_KEY", "APEXRECON_CENSYS_KEY", "APEXRECON_BRAVE_KEY", "APEXRECON_GOOGLE_KEY", "APEXRECON_CENSYS_ID"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("APEXRECON_SERPER_KEY", "k123")
    monkeypatch.setenv("APEXRECON_CENSYS_KEY", "pat")
    monkeypatch.setenv("APEXRECON_BRAVE_KEY", "ignored")              # removed: no longer read
    monkeypatch.setenv("APEXRECON_CENSYS_ID", "ignored")
    cfg = Settings.from_env()
    assert cfg.serper_key == "k123" and cfg.censys_key == "pat"
    assert not any(hasattr(cfg, name) for name in ("brave_key", "google_key", "google_cx", "censys_id", "censys_secret"))


@respx.mock
async def test_dorks_through_serper_post_with_header_and_scope_filter():
    route = respx.post(SERPER).mock(return_value=httpx.Response(200, json={"organic": [
        {"link": "https://files.example.com/db.sql", "title": "dump"}, {"link": "https://elsewhere.org/x", "title": "no"}]}))
    res = await run_scan("example.com", ["dorks"], Settings(serper_key="sk", backoff_base=0, retries=1, dork_delay=0, retry_pause=0), resolve=False)
    assert route.call_count == len(dorks_for("example.com"))
    first = route.calls[0].request
    assert first.headers["x-api-key"] == "sk" and b'"num"' in first.content and b"site:example.com" in first.content
    assert [h.url for h in res.dork_hits] == ["https://files.example.com/db.sql"] and "serper" in res.source_status
    assert res.source_status["serper"].startswith("ok") and "files.example.com" in {s.name for s in res.subdomains}


@respx.mock
async def test_documents_discovered_through_serper():
    respx.get(CDX).mock(return_value=httpx.Response(200, text=""))
    respx.post(SERPER).mock(return_value=httpx.Response(200, json={"organic": [
        {"link": "https://www.example.com/files/annual.pdf", "title": "x"}, {"link": "https://other.org/a.pdf", "title": "y"}]}))
    res = await run_scan("example.com", ["docs"], Settings(serper_key="sk", backoff_base=0, retries=1, dork_delay=0, retry_pause=0), resolve=False)
    assert [d.url for d in res.documents] == ["https://www.example.com/files/annual.pdf"] and res.source_status["search-docs"].startswith("ok")


async def test_no_search_key_message_points_to_the_free_option():
    res = await run_scan("example.com", ["dorks"], S, resolve=False)
    assert "serper.dev" in res.source_status["search-api"] and "no credit card" in res.source_status["search-api"]


@respx.mock
async def test_serper_failure_is_a_clean_source_failure():
    respx.post(SERPER).mock(return_value=httpx.Response(403, json={"message": "Unauthorized", "statusCode": 403}))
    res = await run_scan("example.com", ["dorks"], Settings(serper_key="bad", backoff_base=0, retries=1, dork_delay=0, retry_pause=0), resolve=False)
    assert res.dork_hits == [] and res.errors == []                              # no per-query warning spam: the status carries it
    assert res.source_status["serper"].startswith("failed: all 10 queries failed") and "403" in res.source_status["serper"]


@respx.mock
async def test_serper_partial_failure_is_reported_as_partial():
    ok = httpx.Response(200, json={"organic": [{"link": "https://files.example.com/a.sql", "title": "t"}]})
    respx.post(SERPER).mock(side_effect=[ok, httpx.Response(429)] + [ok] * 8)
    res = await run_scan("example.com", ["dorks"], Settings(serper_key="k", backoff_base=0, retries=1, dork_delay=0, retry_pause=0), resolve=False)
    status = res.source_status["serper"]
    assert status.startswith("partial: 1 of 10 queries failed") and "HTTP 429" in status and "1 hits from the other 9" in status


# ------------------------------------------------------------- keyless GitHub fallback
@respx.mock
async def test_github_keyless_repository_search_finds_repos_and_handles():
    route = respx.get("https://api.github.com/search/repositories").mock(return_value=httpx.Response(200, json={"items": [
        {"html_url": "https://github.com/dev1/site", "full_name": "dev1/site", "owner": {"login": "dev1"}},
        {"html_url": "https://github.com/dev1/other", "full_name": "dev1/other", "owner": {"login": "dev1"}},
        {"html_url": "https://github.com/dev2/x", "full_name": "dev2/x", "owner": None}]}))
    res = await run_scan("example.com", ["identity"], S, resolve=False)
    kinds = [i.kind for i in res.identity]
    assert kinds.count("code-reference") == 3 and kinds.count("developer-handle") == 1 and "leak" not in kinds   # no secret scanning without code access
    assert "keyless repository search" in res.source_status["github"]
    req = route.calls[0].request
    assert "authorization" not in req.headers and "in%3Areadme" in str(req.url)


@respx.mock
async def test_github_keyless_rate_limit_is_reported():
    respx.get("https://api.github.com/search/repositories").mock(return_value=httpx.Response(403, json={"message": "rate limit"}))
    res = await run_scan("example.com", ["identity"], S, resolve=False)
    assert res.source_status["github"].startswith("failed") and "403" in res.source_status["github"]
    assert "no free keyless alternative" in res.source_status["hunter"]


# ------------------------------------------------------------- historical addresses and origin candidates
def test_historical_addresses_are_only_those_no_host_resolves_to_now():
    scan = ScanResult(domain="example.com", subdomains=[
        SubdomainRecord(name="www.example.com", dns_status="resolved", resolved_ips={"104.21.17.3"}, ips={"104.21.17.3", "203.0.113.10"}),
        SubdomainRecord(name="old.example.com", dns_status="unresolved", ips={"203.0.113.10", "198.51.100.9"}),
        SubdomainRecord(name="ghost.example.com", dns_status="wildcard", ips={"192.0.2.1"})])
    hist = historical_addresses(scan, {"104.21.17.3"})
    assert [(h.ip, h.historical, h.seen_for) for h in hist] == [
        ("198.51.100.9", True, ["old.example.com"]), ("203.0.113.10", True, ["old.example.com", "www.example.com"])]


def test_classify_origin_levels():
    medium = IPRecord(ip="203.0.113.10", historical=True, seen_for=["www.example.com"], ports=[443], hostnames=["api.example.com"])
    web_only = IPRecord(ip="203.0.113.11", historical=True, seen_for=["www.example.com"], ports=[80])
    nothing = IPRecord(ip="203.0.113.12", historical=True, seen_for=["www.example.com"], ports=[22])
    cdn = IPRecord(ip="104.16.0.1", historical=True, seen_for=["www.example.com"], cdn="Cloudflare")
    current = IPRecord(ip="203.0.113.13", ports=[443])
    for r in (medium, web_only, nothing, cdn, current):
        classify_origin(r, "example.com")
    assert (medium.risk, web_only.risk, nothing.risk, cdn.risk, current.risk) == ("medium", "medium", "low", "info", "info")
    assert "Possible origin server" in medium.note and "web ports are open" in web_only.note and "Verify only with authorization" in medium.note
    assert "no evidence" in nothing.note and "not an origin server" in cdn.note and current.note == ""


@respx.mock
async def test_pipeline_finds_historical_origin_behind_a_cdn_with_shodan_and_internetdb():
    mock_sources(respx.mock)                                    # OTX says api.example.com / www.example.com were at 203.0.113.10
    respx.get("https://rdap.org/ip/104.21.17.3").mock(return_value=httpx.Response(200, json={"name": "CLOUDFLARENET"}))
    respx.get("https://internetdb.shodan.io/203.0.113.10").mock(return_value=httpx.Response(200, json={"ports": [22, 443], "hostnames": ["www.example.com"]}))
    shodan = respx.get("https://api.shodan.io/shodan/host/203.0.113.10").mock(return_value=httpx.Response(200, json={
        "ports": [443], "hostnames": ["origin.example.com"], "data": [{"port": 443, "product": "nginx", "version": "1.18.0"}]}))
    cf = {"api.example.com": {"104.21.17.3"}, "www.example.com": {"104.21.17.3"}}          # today both are behind Cloudflare
    dns = FakeDns(a=cf, txt={"example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=reject"]})
    res = await run_scan("example.com", ["infra"], Settings(backoff_base=0, retries=2, retry_pause=0, shodan_key="k"), resolver=dns)
    live = next(i for i in res.ips if i.ip == "104.21.17.3")
    hist = next(i for i in res.ips if i.ip == "203.0.113.10")
    assert not live.historical and hist.historical and hist.seen_for == ["api.example.com", "www.example.com"]
    assert hist.ports == [22, 443] and "nginx 1.18.0" in " ".join(hist.services) and hist.hostnames == ["origin.example.com", "www.example.com"]
    assert hist.risk == "medium" and shodan.call_count == 1
    assert "Possible origin server" in hist.note


def test_origin_exposure_in_top_findings_report_and_database(tmp_path):
    r = sample_result()
    r.ips.append(IPRecord(ip="203.0.113.99", historical=True, seen_for=["www.example.com"], ports=[443], hostnames=["a.example.com"],
                          risk="medium", note="Possible origin server: test note. Verify only with authorization."))
    r.ips.append(IPRecord(ip="203.0.113.98", historical=True, seen_for=["old.example.com"], risk="low", note="Historical address ..."))
    s = Session(open_db(str(tmp_path / "o.db")))
    d = scan_to_dict(s, save_scan(s, r))
    origin = [i for i in d["ips"] if i["historical"]]
    assert len(origin) == 2 and origin[0]["seen_for"] == ["www.example.com"] and origin[0]["hostnames"] == ["a.example.com"]
    top = [t for t in top_findings(d) if t["category"] == "possible origin exposure"]
    assert [t["asset"] for t in top] == ["203.0.113.99"] and top[0]["risk"] == "medium"      # the low one is not a top finding
    html = render_html(d)
    assert "historical" in html and "Possible origin server: test note" in html and "possible origin servers" in html


def test_cli_labels_historical_addresses_and_counts_origin_candidates(tmp_path, monkeypatch):
    import apexrecon.cli as cli
    res = sample_result()
    res.ips.append(IPRecord(ip="203.0.113.99", historical=True, seen_for=["www.example.com"], ports=[443], risk="medium", note="Possible origin server: x"))
    async def fake(*a, on_event=None, **k):
        return res
    monkeypatch.setattr(cli, "run_scan", fake)
    out = CliRunner().invoke(app, ["scan", "-t", "example.com", "--db", str(tmp_path / "c.db")], env={"COLUMNS": "200"}).output
    assert "203.0.113.99 (historical)" in out.replace("\n", " ") and "1 possible origin server(s) behind the CDN" in out.replace("\n", " ")
    assert "possible origin exposure" in out


def test_v1_2_2_database_is_upgraded_in_place(tmp_path):
    path = str(tmp_path / "v122.db")
    engine = open_db(path)
    with engine.begin() as c:
        for col in ("historical", "seen_for", "hostnames", "risk_level", "note"):
            c.exec_driver_sql(f"ALTER TABLE ip_assets DROP COLUMN {col}")            # simulate a v1.2.2 database
    s = Session(open_db(path))
    r = sample_result()
    r.ips.append(IPRecord(ip="203.0.113.99", historical=True, risk="low", note="n"))
    assert any(i["historical"] for i in scan_to_dict(s, save_scan(s, r))["ips"])


# ------------------------------------------------------------- Gemini model fallback
GEM = "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent"


def gemini_ok(text="## Overview\nfine"):
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})


def test_gemini_defaults_and_env_override(monkeypatch):
    assert Settings().gemini_models == GEMINI_DEFAULT_MODELS and GEMINI_DEFAULT_MODELS[0] == "gemini-3.8-flash"
    monkeypatch.delenv("APEXRECON_GEMINI_MODEL", raising=False)
    assert Settings.from_env().gemini_models == GEMINI_DEFAULT_MODELS
    monkeypatch.setenv("APEXRECON_GEMINI_MODEL", "my-model")
    assert Settings.from_env().gemini_models == ("my-model",)


@respx.mock
async def test_gemini_falls_through_unavailable_models():
    d = {"meta": {"target": "example.com"}, "subdomains": [], "ips": [], "routes": [], "buckets": [], "documents": [], "identity": [],
         "dork_hits": [], "dns": [], "domain_info": {}, "delta": None}
    first = respx.post(GEM.format("gemini-3.8-flash")).mock(return_value=httpx.Response(404, json={"error": {"message": "model not found"}}))
    second = respx.post(GEM.format("gemini-3.5-flash-lite")).mock(return_value=gemini_ok("## Overview\nused the second model"))
    out = await summarize(d, Settings(gemini_key="k", backoff_base=0, retries=1), "gemini")
    assert "used the second model" in out and first.call_count == 1 and second.call_count == 1


@respx.mock
async def test_gemini_explicit_model_has_no_fallback_and_all_failing_is_a_clean_error():
    d = {"meta": {"target": "example.com"}, "subdomains": [], "ips": [], "routes": [], "buckets": [], "documents": [], "identity": [],
         "dork_hits": [], "dns": [], "domain_info": {}, "delta": None}
    only = respx.post(GEM.format("custom")).mock(return_value=httpx.Response(403, json={"error": "no access"}))
    with pytest.raises(LLMError, match="no Gemini model was usable.*custom.*403"):
        await summarize(d, Settings(gemini_key="k", gemini_models=("custom",), backoff_base=0, retries=1), "gemini")
    assert only.call_count == 1
    respx.post(GEM.format("gemini-3.8-flash")).mock(return_value=httpx.Response(500))
    respx.post(GEM.format("gemini-3.5-flash-lite")).mock(return_value=gemini_ok())
    with pytest.raises(LLMError, match="500"):                      # a server error is not skipped over silently
        await summarize(d, Settings(gemini_key="k", backoff_base=0, retries=1), "gemini")


# ------------------------------------------------------------- Censys Platform API: one Personal Access Token
CENSYS = "https://api.platform.censys.io/v3/global/asset/host/{}"
CENSYS_BODY = {"result": {"resource": {
    "ip": "203.0.113.10", "autonomous_system": {"asn": 64496, "name": "EXAMPLE-AS"},
    "dns": {"names": ["Origin.Example.com"], "reverse_dns": {"names": ["host.example.net"]}},
    "services": [{"port": 443, "protocol": "HTTPS", "transport_protocol": "tcp", "software": [{"product": "nginx", "version": "1.24"}]},
                 {"port": 3306, "protocol": "MYSQL", "transport_protocol": "tcp"}, {"protocol": "NOPORT"}]}}}


@respx.mock
async def test_censys_single_token_headers_parsing_and_status():
    from apexrecon.enrich import enrich_ips
    from apexrecon.http import HttpClient
    route = respx.get(CENSYS.format("203.0.113.10")).mock(return_value=httpx.Response(200, json=CENSYS_BODY))
    respx.get(url__regex=r"https://rdap\.org/ip/.*").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r"https://internetdb\.shodan\.io/.*").mock(return_value=httpx.Response(404))
    scan = ScanResult(domain="example.com", ips=[IPRecord(ip="203.0.113.10")])
    cfg = Settings(backoff_base=0, retries=1, censys_key="my-pat")
    async with HttpClient(cfg) as http:
        await enrich_ips(scan, http, cfg, resolver=None)
    req = route.calls[0].request
    assert req.headers["authorization"] == "Bearer my-pat" and req.headers["accept"] == "application/vnd.censys.api.v3.host.v1+json"
    rec = scan.ips[0]
    assert rec.ports == [443, 3306] and rec.services == ["443/nginx", "3306/mysql"]        # the service without a port is ignored
    assert rec.hostnames == ["host.example.net", "origin.example.com"] and (rec.asn, rec.as_name) == ("64496", "EXAMPLE-AS")
    assert scan.source_status["censys"] == "ok: 1 of 1 addresses"


@respx.mock
async def test_censys_errors_are_reported_and_404_means_no_data():
    from apexrecon.enrich import enrich_ips
    from apexrecon.http import HttpClient
    respx.get(CENSYS.format("203.0.113.10")).mock(return_value=httpx.Response(401, json={"error": "invalid token"}))
    respx.get(CENSYS.format("203.0.113.11")).mock(return_value=httpx.Response(404))
    respx.get(url__regex=r"https://rdap\.org/ip/.*").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r"https://internetdb\.shodan\.io/.*").mock(return_value=httpx.Response(404))
    scan = ScanResult(domain="example.com", ips=[IPRecord(ip="203.0.113.10"), IPRecord(ip="203.0.113.11")])
    cfg = Settings(backoff_base=0, retries=1, censys_key="bad")
    async with HttpClient(cfg) as http:
        await enrich_ips(scan, http, cfg, resolver=None)
    assert scan.source_status["censys"].startswith("partial: 1 of 2 Censys lookups failed") and "HTTP 401" in scan.source_status["censys"]


@respx.mock
async def test_censys_lookups_are_capped_to_protect_credits():
    from apexrecon.enrich import enrich_ips
    from apexrecon.http import HttpClient
    calls = respx.get(url__regex=r"https://api\.platform\.censys\.io/.*").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r"https://rdap\.org/ip/.*").mock(return_value=httpx.Response(404))
    respx.get(url__regex=r"https://internetdb\.shodan\.io/.*").mock(return_value=httpx.Response(404))
    scan = ScanResult(domain="example.com", ips=[IPRecord(ip=f"203.0.113.{n}") for n in range(1, 21)])
    cfg = Settings(backoff_base=0, retries=1, censys_key="t")
    async with HttpClient(cfg) as http:
        await enrich_ips(scan, http, cfg, resolver=None)
    assert calls.call_count == cfg.censys_max_ips == 10                                    # 20 addresses, only 10 lookups


async def test_censys_host_is_limited_to_one_concurrent_request():
    from apexrecon.http import HttpClient
    async with HttpClient(Settings(concurrency=5)) as http:
        assert http._sems["api.platform.censys.io"]._value == 1                           # free accounts allow one at a time
        assert http._sems["api.example.com"]._value == 5                                  # every other host keeps the default
