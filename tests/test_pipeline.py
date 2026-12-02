import json

import httpx
import respx
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from apexrecon.ai import build_telemetry, check_references, restore, summarize
from apexrecon.cli import app
from apexrecon.config import Settings
from apexrecon.db import open_db, save_scan
from apexrecon.delta import compute_delta, latest_two
from apexrecon.export import md_to_html, render_html, render_json, scan_to_dict, top_findings
from apexrecon.models import (BucketRecord, DocumentRecord, DorkHit, IdentityRecord, IPRecord, RouteRecord, ScanResult,
                              SubdomainRecord)

FAST = Settings(backoff_base=0, retries=1)


def sub(name, ips=(), status="resolved", tags=(), http=None):
    return SubdomainRecord(name=name, resolved_ips=set(ips), dns_status=status, tags=list(tags), http_status=http,
                           sources={"crt.sh"})


def scan_a() -> ScanResult:
    return ScanResult(domain="example.com", modules=["infra", "web"], subdomains=[
        sub("www.example.com", ["203.0.113.1"], http=200), sub("old.example.com", ["203.0.113.2"]),
        sub("ghost.example.com", ["198.51.100.7"], status="wildcard")],
        ips=[IPRecord(ip="203.0.113.1", network="TEST-NET-3", ports=[80, 443])],
        routes=[RouteRecord(url="https://www.example.com/admin/", category="admin-panel", risk="high", source="wayback", host="www.example.com")],
        source_status={"crt.sh": "ok: 3 hostnames"})


def scan_b() -> ScanResult:
    r = scan_a()
    r.subdomains = [sub("www.example.com", ["203.0.113.99"], http=403), sub("backup.example.com", ["203.0.113.5"], tags=["backup"]),
                    sub("ghost.example.com", ["198.51.100.7"], status="wildcard"), sub("new-wild.example.com", ["198.51.100.7"], status="wildcard")]
    r.routes.append(RouteRecord(url="https://api.example.com/.env", category="sensitive-file", risk="high", source="wayback", host="api.example.com"))
    r.buckets = [BucketRecord(url="https://example-backup.s3.amazonaws.com/", provider="s3", access_status="public", risk="critical"),
                 BucketRecord(url="https://example-dev.s3.amazonaws.com/", provider="s3", access_status="unchecked")]
    r.identity = [IdentityRecord(kind="leak", value="https://github.com/o/r/blob/x/c.py", source="github",
                                 detail="possible aws-access-key-id AKIA****OP in o/r:c.py", risk="critical")]
    r.documents = [DocumentRecord(url="https://www.example.com/a.pdf", ext="pdf", metadata={"author": "Jane Doe", "paths": "C:\\Users\\jdoe\\a.doc"})]
    r.dork_hits = [DorkHit(url="https://files.example.com/db.sql", dork="q", category="sensitive-files", risk="high", title="<script>alert(1)</script>")]
    r.modules = ["infra", "web"]
    return r


def two_scans(tmp_path):
    engine = open_db(str(tmp_path / "t.db"))
    s = Session(engine)
    return s, save_scan(s, scan_a()), save_scan(s, scan_b())


def test_delta_added_removed_changed_and_wildcards_ignored(tmp_path):
    s, a, b = two_scans(tmp_path)
    assert latest_two(s, "example.com") == (a, b)
    rep = compute_delta(s, a, b)
    sd = rep.kinds["subdomains"]
    assert sd.added == ["backup.example.com"] and sd.removed == ["old.example.com"] and sd.unchanged == 1   # wildcards excluded
    assert {(c.asset, c.field) for c in rep.changed} == {("www.example.com", "ip_addresses"), ("www.example.com", "http_status")}
    assert rep.kinds["routes"].added == ["https://api.example.com/.env"]
    assert rep.kinds["buckets"].added == ["https://example-backup.s3.amazonaws.com/"]      # unchecked candidates ignored
    assert rep.total_added >= 5 and not rep.modules_differ


def test_export_json_and_html_escape_untrusted_text(tmp_path):
    s, a, b = two_scans(tmp_path)
    d = scan_to_dict(s, b)
    assert json.loads(render_json(d))["meta"]["scan_id"] == b and d["delta"]["old_scan"] == a
    top = top_findings(d)
    assert top[0]["risk"] == "critical" and {"cloud bucket", "leak"} <= {t["category"] for t in top}
    html = render_html(d)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "backup.example.com" in html and "Changes since scan" in html and "ghost.example.com" not in html
    assert "AKIAABCDEFGHIJKLMNOP" not in html


def test_markdown_subset_is_escaped():
    out = str(md_to_html("## Risks\n- **bad** <img src=x onerror=alert(1)>\n\ntext"))
    assert "<h4>Risks</h4>" in out and "<b>bad</b>" in out and "<img" not in out


def test_redaction_and_reference_check(tmp_path):
    s, a, b = two_scans(tmp_path)
    d = scan_to_dict(s, b)
    text, mapping = build_telemetry(d, redact=True)
    assert "example.com" not in text and "203.0.113.99" not in text and "target.example" in text
    token = next(t for t, v in mapping.items() if v == "203.0.113.99")
    assert restore(f"see backup.target.example at {token}", mapping) == "see backup.example.com at 203.0.113.99"
    plain, m2 = build_telemetry(d, redact=False)
    assert "backup.example.com" in plain and m2 == {}
    checked = check_references("Hosts: backup.example.com and fake.example.com", d)
    assert "fake.example.com" in checked.split("Verification note")[1] and "backup.example.com" not in checked.split("Verification note")[1]


@respx.mock
async def test_summarize_ollama_local_no_redaction_and_gemini_redacted(tmp_path):
    s, a, b = two_scans(tmp_path)
    d = scan_to_dict(s, b)
    oll = respx.post("http://localhost:11434/api/chat").mock(return_value=httpx.Response(200, json={"message": {"content": "## Overview\nbackup.example.com is risky"}}))
    out = await summarize(d, FAST, "ollama")
    sent = oll.calls.last.request.content.decode()
    assert "backup.example.com" in sent and "untrusted" in sent and "backup.example.com is risky" in out
    gem = respx.post(url__regex=r"https://generativelanguage\.googleapis\.com/.*generateContent").mock(
        return_value=httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": "backup.target.example exposed"}]}}]}))
    out = await summarize(d, Settings(gemini_key="k", backoff_base=0, retries=1), "gemini")
    sent = gem.calls.last.request.content.decode()
    assert "example.com" not in sent and "203.0.113" not in sent and "backup.example.com exposed" in out
    assert gem.calls.last.request.headers["x-goog-api-key"] == "k"


def test_cli_full_flow_scan_delta_export_summarize(tmp_path, monkeypatch):
    db = str(tmp_path / "x.db")
    engine = open_db(db)
    with Session(engine) as s:
        save_scan(s, scan_a()); save_scan(s, scan_b())
    r = CliRunner()
    assert "Delta summary" in r.invoke(app, ["delta", "-t", "example.com", "--db", db]).output
    out = tmp_path / "r.html"
    assert r.invoke(app, ["export", "--scan-id", "2", "-f", "html", "-o", str(out), "--db", db]).exit_code == 0 and "ApexRecon" in out.read_text()
    j = tmp_path / "r.json"
    assert r.invoke(app, ["export", "--scan-id", "2", "-f", "json", "-o", str(j), "--db", db]).exit_code == 0 and json.loads(j.read_text())["delta"]
    assert "2" in r.invoke(app, ["history", "--db", db]).output
    assert r.invoke(app, ["export", "--scan-id", "99", "--db", db]).exit_code != 0
    assert "mysql" in r.invoke(app, ["dorks", "-t", "example.com"]).output
    # AI summary stored and shown in later exports
    with respx.mock:
        respx.post("http://localhost:11434/api/chat").mock(return_value=httpx.Response(200, json={"message": {"content": "## Overview\nAll clear."}}))
        res = r.invoke(app, ["summarize", "--scan-id", "2", "--db", db])
    assert res.exit_code == 0 and "All clear" in res.output
    out2 = tmp_path / "r2.html"
    r.invoke(app, ["export", "--scan-id", "2", "-o", str(out2), "--db", db])
    assert "Executive summary" in out2.read_text() and "All clear" in out2.read_text()


# ---------------------------------------------------------------- v1.1: failure-aware delta, upgrades, display
def mk(subs, routes=(), status=None):
    return ScanResult(domain="example.com", modules=["infra", "web"], source_status=status or {},
                      subdomains=[SubdomainRecord(name=n, resolved_ips={"203.0.113.1"}, dns_status="resolved", sources=set(src))
                                  for n, src in subs],
                      routes=[RouteRecord(url=u, category="admin-panel", risk="high", source="wayback", host="example.com") for u in routes])


def test_delta_marks_changes_caused_by_a_failed_source_as_unverified(tmp_path):
    s = Session(open_db(str(tmp_path / "d.db")))
    a = save_scan(s, mk([("www.example.com", ["certspotter"])], status={"crt.sh": "failed: HTTP 502", "certspotter": "ok: 1"}))
    b = save_scan(s, mk([("www.example.com", ["certspotter"]), ("chatbot.example.com", ["crt.sh"]),
                         ("mail.example.com", ["crt.sh", "certspotter"])], status={"crt.sh": "ok: 2", "certspotter": "ok: 2"}))
    rep = compute_delta(s, a, b)
    sd = rep.kinds["subdomains"]
    assert sd.unverified_added == ["chatbot.example.com"]          # only crt.sh saw it, and crt.sh failed last time
    assert sd.added == ["mail.example.com"]                         # certspotter worked last time and missed it: real
    assert rep.total_added == 1 and rep.total_unverified == 1 and "crt.sh failed in scan #1" in rep.warnings[0]


def test_delta_does_not_report_routes_as_gone_when_wayback_failed(tmp_path):
    s = Session(open_db(str(tmp_path / "d.db")))
    urls = [f"https://example.com/admin{i}/" for i in range(3)]
    a = save_scan(s, mk([("www.example.com", ["crt.sh"])], urls, {"wayback": "ok: 3", "crt.sh": "ok: 1"}))
    b = save_scan(s, mk([("www.example.com", ["crt.sh"])], [], {"wayback": "failed: ReadTimeout", "crt.sh": "ok: 1"}))
    rep = compute_delta(s, a, b)
    assert rep.kinds["routes"].removed == [] and len(rep.kinds["routes"].unverified_removed) == 3
    assert rep.total_removed == 0 and rep.total_unverified == 3


def test_delta_with_clean_scans_is_unchanged_behavior(tmp_path):
    s = Session(open_db(str(tmp_path / "d.db")))
    ok = {"crt.sh": "ok: 1", "wayback": "ok: 1"}
    a = save_scan(s, mk([("a.example.com", ["crt.sh"])], ["https://example.com/admin/"], ok))
    b = save_scan(s, mk([("b.example.com", ["crt.sh"])], [], ok))
    rep = compute_delta(s, a, b)
    assert (rep.kinds["subdomains"].added, rep.kinds["subdomains"].removed) == (["b.example.com"], ["a.example.com"])
    assert rep.kinds["routes"].removed == ["https://example.com/admin/"] and rep.total_unverified == 0 and rep.warnings == []


def test_v1_0_database_is_upgraded_in_place(tmp_path):
    path = str(tmp_path / "old.db")
    engine = open_db(path)
    with engine.begin() as c:
        c.exec_driver_sql("ALTER TABLE ip_assets DROP COLUMN cdn")           # simulate a v1.0 database
    s = Session(open_db(path))                                               # reopening adds the column back
    r = scan_a(); r.ips = [IPRecord(ip="104.21.17.3", network="CLOUDFLARENET", cdn="Cloudflare")]
    sid = save_scan(s, r)
    assert scan_to_dict(s, sid)["ips"][0]["cdn"] == "Cloudflare"


def test_report_downgrades_unresolved_hosts_and_labels_cdn(tmp_path):
    r = scan_a()
    r.subdomains = [sub("backup.example.com", [], status="unresolved", tags=["backup"]),
                    sub("beta-admin.example.com", ["104.21.17.3"], tags=["admin-panel"])]
    r.ips = [IPRecord(ip="104.21.17.3", network="CLOUDFLARENET", ports=[80, 443, 8080], cdn="Cloudflare")]
    r.source_status = {"crt.sh": "failed: HTTP 502", "certspotter": "ok: 5"}
    s = Session(open_db(str(tmp_path / "r.db")))
    d = scan_to_dict(s, save_scan(s, r))
    top = {t["asset"]: t for t in top_findings(d)}
    assert top["backup.example.com"]["risk"] == "low" and top["backup.example.com"]["category"].startswith("historical host")
    assert top["beta-admin.example.com"]["risk"] == "high"
    html = render_html(d)
    assert "CDN edge (Cloudflare)" in html and "Incomplete data" in html and "crt.sh failed" in html


def _many_added(tmp_path, n):
    db = str(tmp_path / "m.db")
    s = Session(open_db(db))
    ok = {"crt.sh": "ok: 1"}
    save_scan(s, mk([("keep.example.com", ["crt.sh"])], status=ok))
    save_scan(s, mk([("keep.example.com", ["crt.sh"])] + [(f"h{i}.example.com", ["crt.sh"]) for i in range(n)], status=ok))
    return db


def test_cli_delta_output_is_capped_unless_full(tmp_path):
    db = _many_added(tmp_path, 60)
    capped = CliRunner().invoke(app, ["delta", "-t", "example.com", "--db", db]).output
    assert "40 more (use --full)" in capped and capped.count("+ h") == 20
    full = CliRunner().invoke(app, ["delta", "-t", "example.com", "--db", db, "--full"]).output
    assert full.count("+ h") == 60 and "use --full" not in full


def test_cli_shows_unverified_in_delta(tmp_path):
    db = str(tmp_path / "u.db")
    s = Session(open_db(db))
    save_scan(s, mk([("a.example.com", ["certspotter"])], status={"crt.sh": "failed: x", "certspotter": "ok: 1"}))
    save_scan(s, mk([("a.example.com", ["certspotter"]), ("new.example.com", ["crt.sh"])], status={"crt.sh": "ok: 2", "certspotter": "ok: 1"}))
    out = CliRunner().invoke(app, ["delta", "-t", "example.com", "--db", db]).output
    assert "0 confirmed new" in out and "unverified" in out and "new.example.com" in out and "crt.sh failed in scan #1" in out


def test_pdf_error_message_keeps_square_brackets(tmp_path, monkeypatch):
    db = str(tmp_path / "p.db")
    s = Session(open_db(db)); save_scan(s, scan_a())
    monkeypatch.setattr("apexrecon.cli.render_pdf", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("install 'apexrecon[pdf]' first")))
    r = CliRunner().invoke(app, ["export", "--scan-id", "1", "-f", "pdf", "--db", db])
    assert r.exit_code == 1 and "apexrecon[pdf]" in r.output


def test_done_panel_says_buckets_were_not_checked(tmp_path, monkeypatch):
    import apexrecon.cli as cli
    res = scan_a(); res.buckets = [BucketRecord(url=f"https://b{i}.s3.amazonaws.com/", provider="s3", access_status="unchecked") for i in range(5)]
    async def fake(*a, **k): return res
    monkeypatch.setattr(cli, "run_scan", fake)
    out = CliRunner().invoke(app, ["scan", "-t", "example.com", "-m", "infra", "--no-resolve", "--db", str(tmp_path / "b.db")]).output
    assert "0 cloud buckets found" in out and "5 candidate names NOT checked" in out
