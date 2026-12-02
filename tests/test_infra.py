import httpx
import pytest
import respx
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from apexrecon.cli import app
from apexrecon.config import Settings
from apexrecon.db import Scan, Subdomain, open_db, save_scan
from apexrecon.orchestrator import run_scan
from apexrecon.util import normalize_domain, target_in_scope

FAST = Settings(vt_api_key=None, backoff_base=0, retries=2, retry_pause=0)

CRT = [
    {"name_value": "example.com\n*.example.com", "not_before": "2024-03-01T00:00:00"},
    {"name_value": "www.example.com\nDEV.example.com", "not_before": "2023-01-05T00:00:00"},
    {"name_value": "www.example.com", "not_before": "2022-06-01T00:00:00"},
    {"name_value": "evil.com", "not_before": "2024-01-01T00:00:00"},   # out of scope, must be dropped
]
OTX = {"passive_dns": [
    {"hostname": "api.example.com", "address": "203.0.113.10", "record_type": "A"},
    {"hostname": "www.example.com", "address": "203.0.113.10", "record_type": "A"},
    {"hostname": "mail.example.com", "address": "mx.example.net", "record_type": "CNAME"},
]}
CERTSPOTTER = [{"dns_names": ["shop.example.com", "*.example.com"], "not_before": "2024-05-02T00:00:00Z"}]
URLSCAN = {"results": [{"page": {"domain": "www.example.com"}}, {"page": {"domain": "git.example.com"}}, {"page": {"domain": "other.org"}}]}
RDAP_DOMAIN = {"ldhName": "example.com", "status": ["client transfer prohibited"],
               "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}, {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"}],
               "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
               "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar Inc."]]]}]}
RDAP = {"name": "TEST-NET-3", "startAddress": "203.0.113.0", "endAddress": "203.0.113.255", "country": "US"}


def mock_sources(router: respx.MockRouter):
    router.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=CRT))
    router.get("https://api.certspotter.com/v1/issuances").mock(return_value=httpx.Response(200, json=CERTSPOTTER))
    router.get("https://urlscan.io/api/v1/search/").mock(return_value=httpx.Response(200, json=URLSCAN))
    router.get("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns").mock(
        return_value=httpx.Response(200, json=OTX))
    router.get("https://rdap.org/domain/example.com").mock(return_value=httpx.Response(200, json=RDAP_DOMAIN))
    router.get("https://rdap.org/ip/203.0.113.10").mock(return_value=httpx.Response(200, json=RDAP))
    router.get("https://internetdb.shodan.io/203.0.113.10").mock(
        return_value=httpx.Response(200, json={"ports": [443, 80]}))


@respx.mock
async def test_merge_dedupes_filters_and_tags():
    mock_sources(respx.mock)
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    names = [s.name for s in res.subdomains]
    assert names == ["api.example.com", "dev.example.com", "example.com", "git.example.com",
                     "mail.example.com", "shop.example.com", "www.example.com"]
    www = next(s for s in res.subdomains if s.name == "www.example.com")
    assert www.sources == {"crt.sh", "otx", "urlscan"} and www.ips == {"203.0.113.10"}
    assert www.first_cert_seen == "2022-06-01"                      # earliest cert date wins
    assert next(s for s in res.subdomains if s.name == "dev.example.com").tags == ["dev-staging"]
    assert next(s for s in res.subdomains if s.name == "git.example.com").tags == ["devops"]
    ip = res.ips[0]
    assert (ip.network, ip.country, ip.ports) == ("TEST-NET-3", "US", [80, 443])
    assert res.source_status["crt.sh"].startswith("ok") and res.source_status["virustotal"].startswith("skipped")
    assert res.domain_info["registrar"] == "Example Registrar Inc." and res.domain_info["expires"] == "2027-08-13"
    assert res.domain_info["nameservers"] == "a.iana-servers.net" and res.source_status["urlscan"] == "ok: 2 hostnames (3 scan results returned)"


@respx.mock
async def test_one_failing_source_does_not_kill_scan():
    mock_sources(respx.mock)
    respx.mock.get("https://crt.sh/").mock(return_value=httpx.Response(503))
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    assert res.source_status["crt.sh"].startswith("failed")
    assert "api.example.com" in [s.name for s in res.subdomains]


@respx.mock
async def test_429_is_retried_then_succeeds():
    mock_sources(respx.mock)
    respx.mock.get("https://crt.sh/").mock(side_effect=[httpx.Response(429), httpx.Response(200, json=CRT)])
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    assert res.source_status["crt.sh"].startswith("ok")


@respx.mock
async def test_rate_limit_reported_clearly():
    mock_sources(respx.mock)
    respx.mock.get("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns").mock(
        return_value=httpx.Response(429))
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    assert "rate limited" in res.source_status["otx"]


@respx.mock
async def test_optional_keys_are_used():
    mock_sources(respx.mock)
    vt = respx.mock.get("https://www.virustotal.com/api/v3/domains/example.com/subdomains").mock(
        return_value=httpx.Response(200, json={"data": [{"id": "vpn.example.com"}], "links": {}}))
    otx = respx.mock.get("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns").mock(
        return_value=httpx.Response(200, json=OTX))
    res = await run_scan("example.com", ["infra"], Settings(vt_api_key="k", otx_api_key="o", backoff_base=0, retries=2, retry_pause=0),
                         resolve=False)
    assert vt.called and "vpn.example.com" in [s.name for s in res.subdomains]
    assert otx.calls.last.request.headers["x-otx-api-key"] == "o"


@respx.mock
async def test_save_scan_roundtrip(tmp_path):
    mock_sources(respx.mock)
    res = await run_scan("example.com", ["infra"], FAST, resolve=False)
    engine = open_db(str(tmp_path / "t.db"))
    with Session(engine) as s:
        sid = save_scan(s, res)
        assert s.get(Scan, sid).target.domain_name == "example.com"
        assert s.query(Subdomain).filter_by(scan_id=sid).count() == 7
        assert s.query(Subdomain).filter_by(subdomain="dev.example.com").one().tags == "dev-staging"


def test_old_database_is_rejected(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("create table scans (id integer primary key, target_id integer)")
    con.commit(); con.close()
    with pytest.raises(RuntimeError, match="older ApexRecon"):
        open_db(str(path))


def test_domain_and_scope_helpers():
    assert normalize_domain(" Example.COM. ") == "example.com"
    with pytest.raises(ValueError):
        normalize_domain("not a domain")
    assert target_in_scope("a.example.com", ["example.com"])
    assert not target_in_scope("notexample.com", ["example.com"])


def test_cli_refuses_out_of_scope(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("# approved\nclient.com\n")
    r = CliRunner().invoke(app, ["scan", "-t", "other.com", "--scope-file", str(scope), "--db", str(tmp_path / "x.db")])
    assert r.exit_code == 2 and "Refusing" in r.output


@respx.mock
def test_cli_end_to_end_no_resolve(tmp_path):
    mock_sources(respx.mock)
    r = CliRunner().invoke(app, ["scan", "-t", "example.com", "-m", "infra", "--no-resolve", "--db", str(tmp_path / "x.db")])
    assert r.exit_code == 0, r.output
    assert "api.example.com" in r.output and "TEST-NET-3" in r.output and "Source health" in r.output
