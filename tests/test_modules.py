import io
import json
import zipfile

import httpx
import respx
from pypdf import PdfWriter

from apexrecon.config import Settings
from apexrecon.metadata import extract_metadata
from apexrecon.modules.dorks import dorks_for
from apexrecon.modules.web import bucket_candidates, bucket_url, classify_bucket
from apexrecon.orchestrator import run_scan
from apexrecon.risk import classify_route, host_risk, is_crawler_trap

S = Settings(backoff_base=0, retries=1, dork_delay=0, retry_pause=0)
CDX = "https://web.archive.org/cdx/search/cdx"


def test_route_classification():
    assert classify_route("/logo.png") is None
    assert classify_route("/.env") == ("sensitive-file", "high")
    assert classify_route("/backup.sql") == ("sensitive-file", "high")
    assert classify_route("/wp-admin/") == ("admin-panel", "high")
    assert classify_route("/swagger-ui/index.html") == ("api-docs", "medium")
    assert classify_route("/api/v1/users") == ("api-route", "low")
    assert classify_route("/about-us") is None
    # false positives seen on a real scan
    assert classify_route("/author/admin/") is None                                  # WordPress author archive
    assert classify_route("/news-events/page/2/contact-form-7/v1") is None           # bare /v1 is not an API route
    assert classify_route("/wp-json/wp/v2/users") == ("api-route", "low")


def test_crawler_traps_detected():
    assert is_crawler_trap("/news/page/2/contact-form-7/v1/page/2/contact-form-7/v1")
    assert is_crawler_trap("/a/b/c/d/e/f/g/h/i")
    assert not is_crawler_trap("/blog/2024/05/post-name")
    assert classify_route("/x/page/2/contact-form-7/v1/page/2/contact-form-7/v1/admin/") is None


def test_unresolved_hosts_are_downgraded():
    assert host_risk(["backup"], "unresolved") == "low" and host_risk(["backup"], "resolved") == "high"
    assert host_risk(["api"], "unresolved") == "low" and host_risk([], "unresolved") == "info"


def test_bucket_candidates_and_classification():
    c = bucket_candidates("acme.example.com")
    assert "acme-backup" in c["s3"] and "backup-acme" in c["gcs"]
    assert all(3 <= len(n) <= 24 and n.isalnum() for n in c["azure"])
    assert bucket_url("s3", "acme") == "https://acme.s3.amazonaws.com/"
    assert classify_bucket("s3", 200) == ("public", "critical")
    assert classify_bucket("gcs", 403) == ("private", "info")
    assert classify_bucket("s3", 404) is None and classify_bucket("azure", None) is None
    assert classify_bucket("azure", 400) == ("account exists", "info")


@respx.mock
async def test_web_module_routes_hosts_and_bucket_check():
    respx.get(CDX).mock(return_value=httpx.Response(200, json=[
        ["original", "statuscode"],
        ["https://api.example.com/api/v1/users?id=5", "200"],
        ["https://www.example.com/.env", "200"],
        ["https://www.example.com/img/logo.png", "200"],
        ["https://other.org/admin/", "200"],
    ]))
    respx.head(url__regex=r"https://example\.s3\.amazonaws\.com/").mock(return_value=httpx.Response(200))
    respx.head(url__regex=r"https://example-(backup|dev)\.s3\.amazonaws\.com/").mock(return_value=httpx.Response(403))
    respx.head(url__regex=r".*").mock(return_value=httpx.Response(404))
    s = Settings(backoff_base=0, retries=1, check_buckets=True, retry_pause=0)
    res = await run_scan("example.com", ["web"], s, resolve=False)
    assert {r.url for r in res.routes} == {"https://api.example.com/api/v1/users", "https://www.example.com/.env"}
    assert next(r for r in res.routes if r.url.endswith(".env")).risk == "high"
    assert {x.name for x in res.subdomains} == {"api.example.com", "www.example.com"}      # other.org ignored
    public = [b for b in res.buckets if b.access_status == "public"]
    assert public and public[0].risk == "critical" and public[0].url == "https://example.s3.amazonaws.com/"
    assert any(b.access_status == "private" for b in res.buckets)
    assert res.source_status["cloud-buckets"].startswith("ok")


@respx.mock
async def test_buckets_not_checked_by_default():
    respx.get(CDX).mock(return_value=httpx.Response(200, text=""))       # CDX returns an empty body when nothing found
    res = await run_scan("example.com", ["web"], S, resolve=False)
    assert res.buckets and all(b.access_status == "unchecked" for b in res.buckets)
    assert res.source_status["cloud-buckets"].startswith("unchecked")


def _docx(author: str, modified_by: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("docProps/core.xml", f"<cp:coreProperties><dc:creator>{author}</dc:creator>"
                   f"<cp:lastModifiedBy>{modified_by}</cp:lastModifiedBy></cp:coreProperties>")
        z.writestr("docProps/app.xml", "<Properties><Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion></Properties>")
    return buf.getvalue()


def _pdf(author: str) -> bytes:
    w = PdfWriter(); w.add_blank_page(100, 100)
    w.add_metadata({"/Author": author, "/Producer": "Acrobat Distiller 9.0", "/Creator": r"C:\Users\jdoe\Desktop\report.doc"})
    buf = io.BytesIO(); w.write(buf); return buf.getvalue()


def test_metadata_extraction():
    m = extract_metadata("docx", _docx("jdoe", "asmith"))
    assert (m["author"], m["last_modified_by"], m["software"], m["software_version"]) == ("jdoe", "asmith", "Microsoft Office Word", "16.0000")
    p = extract_metadata("pdf", _pdf("Jane Doe"))
    assert p["author"] == "Jane Doe" and p["producer"].startswith("Acrobat") and "C:\\Users\\jdoe" in p["paths"]
    assert extract_metadata("pdf", b"not a pdf") == {}
    assert extract_metadata("docx", b"junk") == {}


@respx.mock
async def test_docs_module_downloads_archived_copy_only_when_asked():
    rows = [["timestamp", "original"], ["20230101000000", "https://www.example.com/files/report.pdf"],
            ["20230202000000", "https://evil.com/x.pdf"]]
    respx.get(CDX).mock(return_value=httpx.Response(200, json=rows))
    arch = respx.get("https://web.archive.org/web/20230101000000id_/https://www.example.com/files/report.pdf").mock(
        return_value=httpx.Response(200, content=_pdf("Jane Doe")))
    res = await run_scan("example.com", ["docs"], S, resolve=False)
    assert not arch.called and len(res.documents) == 1 and res.documents[0].metadata == {}
    res = await run_scan("example.com", ["docs"], Settings(backoff_base=0, retries=1, fetch_docs=True, retry_pause=0), resolve=False)
    assert arch.called and res.documents[0].metadata["author"] == "Jane Doe"
    assert any(i.kind == "username" and i.value == "Jane Doe" for i in res.identity)
    assert not any("example.com" in str(c.request.url) and c.request.url.host == "www.example.com" for c in respx.calls)   # target never contacted


@respx.mock
async def test_identity_module_masks_secrets():
    frag = "aws_key = AKIAABCDEFGHIJKLMNOP\npassword = 'hunter2hunter2hunter2'"
    respx.get("https://api.github.com/search/code").mock(return_value=httpx.Response(200, json={"items": [
        {"html_url": "https://github.com/o/r/blob/x/c.py", "path": "c.py", "repository": {"full_name": "o/r"},
         "text_matches": [{"fragment": frag}]}]}))
    respx.get("https://api.hunter.io/v2/domain-search").mock(return_value=httpx.Response(200, json={
        "data": {"pattern": "{first}.{last}"}, "meta": {"results": 42}}))
    res = await run_scan("example.com", ["identity"], Settings(github_token="t", hunter_key="k", backoff_base=0, retries=1, retry_pause=0), resolve=False)
    leaks = [i for i in res.identity if i.kind == "leak"]
    assert {"aws-access-key-id", "generic-credential"} <= {k for i in leaks for k in ("aws-access-key-id", "generic-credential") if k in i.detail}
    blob = json.dumps([i.model_dump() for i in res.identity])
    assert "AKIAABCDEFGHIJKLMNOP" not in blob and "hunter2hunter2hunter2" not in blob and "AKIA****OP" in blob
    assert any(i.kind == "email-pattern" and i.value == "{first}.{last}@example.com" for i in res.identity)
    respx.get("https://api.github.com/search/repositories").mock(return_value=httpx.Response(200, json={"items": []}))
    keyless = await run_scan("example.com", ["identity"], S, resolve=False)           # no token: keyless repository search
    assert "keyless repository search" in keyless.source_status["github"] and keyless.identity == []
    assert keyless.source_status["hunter"].startswith("skipped") and keyless.source_status["hibp"].startswith("skipped")


@respx.mock
async def test_dorks_module_uses_official_api_and_filters_scope():
    route = respx.post("https://google.serper.dev/search").mock(return_value=httpx.Response(200, json={"organic": [
        {"link": "https://files.example.com/db.sql", "title": "dump"}, {"link": "https://elsewhere.org/x", "title": "no"}]}))
    res = await run_scan("example.com", ["dorks"], Settings(serper_key="k", backoff_base=0, retries=1, dork_delay=0, retry_pause=0), resolve=False)
    assert route.call_count == len(dorks_for("example.com"))
    assert [h.url for h in res.dork_hits] == ["https://files.example.com/db.sql"]
    assert res.dork_hits[0].risk in ("high", "medium", "low") and "files.example.com" in {s.name for s in res.subdomains}
    none = await run_scan("example.com", ["dorks"], S, resolve=False)
    assert none.source_status["search-api"].startswith("skipped")


@respx.mock
async def test_route_cap_per_directory_and_trap_filtering():
    rows = [["original", "statuscode"]] + [[f"https://www.example.com/wp-json/p{i}/x", "200"] for i in range(30)]
    rows += [["https://www.example.com/a/page/2/b/page/2/b/admin/", "200"]]           # trap: dropped
    respx.get(CDX).mock(return_value=httpx.Response(200, json=rows))
    res = await run_scan("example.com", ["web"], S, resolve=False)
    assert len(res.routes) == 5 and all(r.category == "api-route" for r in res.routes)   # capped per (host, category, dir)


@respx.mock
async def test_failed_source_is_retried_once_automatically():
    respx.get("https://crt.sh/").mock(side_effect=[httpx.Response(502), httpx.Response(200, json=[{"name_value": "a.example.com", "not_before": "2024-01-01"}])])
    for url in ("https://api.certspotter.com/v1/issuances", "https://urlscan.io/api/v1/search/", "https://rdap.org/domain/example.com",
                "https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns"):
        respx.get(url).mock(return_value=httpx.Response(200, json=[] if "certspotter" in url else {}))
    res = await run_scan("example.com", ["infra"], Settings(backoff_base=0, retries=1, retry_pause=0), resolve=False)
    assert res.source_status["crt.sh"] == "ok: 1 hostnames (after retry)" and [s.name for s in res.subdomains] == ["a.example.com"]


@respx.mock
async def test_wayback_timeout_is_retried_with_longer_timeout():
    ok = httpx.Response(200, json=[["original", "statuscode"]])
    route = respx.get(CDX).mock(side_effect=[httpx.ReadTimeout("slow"), httpx.ReadTimeout("slow"), ok, ok])
    res = await run_scan("example.com", ["web"], Settings(backoff_base=0, retries=1, retry_pause=0), resolve=False)
    assert route.call_count == 4 and res.source_status["wayback"].startswith("ok")


def test_cdn_detection():
    from apexrecon.enrich import detect_cdn
    assert detect_cdn("CLOUDFLARENET") == "Cloudflare" and detect_cdn("AKAMAI-ASN1") == "Akamai"
    assert detect_cdn("TEST-NET-3") is None and detect_cdn(None) is None
