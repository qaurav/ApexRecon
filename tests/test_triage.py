import httpx
import respx

from apexrecon.config import Settings
from apexrecon.models import ScanResult, SubdomainRecord
from apexrecon.triage import ancestor_zones, detect_wildcards, triage

S = Settings(backoff_base=0, retries=1)


class FakeResolver:
    """Deterministic DNS: explicit records, plus wildcard zones answering any unknown name."""
    def __init__(self, records: dict[str, set[str]], wildcards: dict[str, set[str]] | None = None):
        self.records, self.wildcards = records, wildcards or {}

    async def resolve(self, name: str) -> set[str]:
        if name in self.records:
            return self.records[name]
        for zone, ips in self.wildcards.items():
            if name.endswith("." + zone):
                return ips
        return set()


def make_scan(*names: str) -> ScanResult:
    return ScanResult(domain="example.com", subdomains=[SubdomainRecord(name=n) for n in names])


def test_ancestor_zones():
    assert ancestor_zones("a.b.example.com", "example.com") == ["b.example.com", "example.com"]
    assert ancestor_zones("www.example.com", "example.com") == ["example.com"]
    assert ancestor_zones("example.com", "example.com") == []


async def test_wildcard_detected_only_when_nonexistent_names_resolve():
    r = FakeResolver({}, {"example.com": {"198.51.100.7"}})
    assert await detect_wildcards(["example.com", "clean.org"], r) == {"example.com": {"198.51.100.7"}}


async def test_wildcard_hosts_discarded_real_hosts_kept():
    scan = make_scan("real.example.com", "ghost.example.com", "mixed.example.com")
    r = FakeResolver(
        {"real.example.com": {"203.0.113.5"},                          # distinct IP: real
         "mixed.example.com": {"198.51.100.7", "203.0.113.9"}},        # wildcard IP + own IP: real
        {"example.com": {"198.51.100.7"}},                              # ghost.* only exists via the wildcard
    )
    await triage(scan, r, S)
    status = {s.name: s.dns_status for s in scan.subdomains}
    assert status["real.example.com"] == "resolved"
    assert status["mixed.example.com"] == "resolved"
    assert status["ghost.example.com"] == "wildcard"
    assert scan.wildcard_enabled and scan.wildcard_ips == ["198.51.100.7"]


async def test_nested_wildcard_zone():
    scan = make_scan("x.stage.example.com", "www.example.com")
    r = FakeResolver({"www.example.com": {"203.0.113.1"}}, {"stage.example.com": {"192.0.2.99"}})
    await triage(scan, r, S)
    status = {s.name: s.dns_status for s in scan.subdomains}
    assert status == {"www.example.com": "resolved", "x.stage.example.com": "wildcard"}


async def test_unresolved_when_no_wildcard():
    scan = make_scan("old.example.com")
    await triage(scan, FakeResolver({}), S)
    assert scan.subdomains[0].dns_status == "unresolved" and not scan.wildcard_enabled


@respx.mock
async def test_head_probe_marks_live_hosts_only():
    scan = make_scan("up.example.com", "down.example.com", "ghost.example.com")
    r = FakeResolver({"up.example.com": {"203.0.113.1"}, "down.example.com": {"203.0.113.2"}},
                     {"example.com": {"198.51.100.7"}})
    respx.head("https://up.example.com/").mock(return_value=httpx.Response(403, headers={"Server": "nginx/1.18.0"}))
    respx.head("https://down.example.com/").mock(side_effect=httpx.ConnectError("refused"))
    respx.head("http://down.example.com/").mock(side_effect=httpx.ConnectError("refused"))
    ghost = respx.head("https://ghost.example.com/").mock(return_value=httpx.Response(200))
    await triage(scan, r, S, probe=True)
    by = {s.name: s for s in scan.subdomains}
    assert (by["up.example.com"].is_live, by["up.example.com"].http_status, by["up.example.com"].server) == (True, 403, "nginx/1.18.0")
    assert by["down.example.com"].is_live is False
    assert by["ghost.example.com"].is_live is None and not ghost.called   # wildcard hosts never probed


async def test_probe_off_by_default():
    scan = make_scan("up.example.com")
    await triage(scan, FakeResolver({"up.example.com": {"203.0.113.1"}}), S)
    assert scan.subdomains[0].is_live is None
