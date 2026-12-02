"""Exercises the REAL dnspython-based resolver, wildcard triage and DNS audit against a tiny DNS server on localhost.

No internet is used. This validates the actual DNS wire handling (A/AAAA, TXT chunk joining, CNAME, NXDOMAIN,
NODATA) that the fake resolvers in the other tests cannot.
"""
import socket
import threading

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

from apexrecon.config import Settings
from apexrecon.dnsaudit import audit_dns
from apexrecon.models import ScanResult, SubdomainRecord
from apexrecon.triage import DnsResolver, triage

ZONE = {   # (name, type) -> rdata texts
    ("example.test.", "NS"): ["ns1.host.test."],
    ("example.test.", "MX"): ["10 mail.example.test."],
    ("example.test.", "TXT"): ['"v=spf1 " "include:_spf.mail.test +all"'],          # two chunks: must be joined
    ("example.test.", "CAA"): ['0 issue "letsencrypt.org"'],
    ("www.example.test.", "A"): ["203.0.113.5"],
    ("www.example.test.", "AAAA"): ["2001:db8::5"],
    ("live.example.test.", "CNAME"): ["www.example.test."],
    ("docs.example.test.", "CNAME"): ["gone.github.io."],                            # target does not exist
}
WILDCARD_SUFFIX, WILDCARD_IP = ".wild.example.test.", "198.51.100.7"
NAMES = {n for n, _ in ZONE}
SERVFAIL_ALWAYS = {"broken.example.test."}                       # every query -> SERVFAIL
SERVFAIL_FOR = {("_dmarc.example.test.", "TXT")}                  # one record type fails, the rest of the zone is fine
SILENT = {"silent.example.test."}                                 # the server never answers (timeout)
flaky_hits = {"n": 0}                                             # flaky.example.test: SERVFAIL once, then a normal answer
ZONE[("flaky.example.test.", "A")] = ["203.0.113.77"]
NAMES.add("flaky.example.test.")


def answer(query: dns.message.Message) -> dns.message.Message | None:
    q = query.question[0]
    name, rtype = q.name.to_text().lower(), dns.rdatatype.to_text(q.rdtype)
    if name in SILENT:
        return None                                       # drop the query: the client times out
    resp = dns.message.make_response(query)
    resp.flags |= dns.flags.AA
    if name in SERVFAIL_ALWAYS or (name, rtype) in SERVFAIL_FOR:
        resp.set_rcode(dns.rcode.SERVFAIL)
        return resp
    if name == "flaky.example.test." and rtype == "A":
        flaky_hits["n"] += 1
        if flaky_hits["n"] == 1:
            resp.set_rcode(dns.rcode.SERVFAIL)            # transient failure: the retry must recover
            return resp
    if name.endswith(WILDCARD_SUFFIX) and rtype == "A":
        resp.answer.append(dns.rrset.from_text(name, 60, "IN", "A", WILDCARD_IP))
        return resp
    cname = ZONE.get((name, "CNAME"))
    if cname and rtype != "CNAME":                       # follow-able CNAME, as a real server would send
        resp.answer.append(dns.rrset.from_text(name, 60, "IN", "CNAME", cname[0]))
        target = cname[0].lower()
        if (target, rtype) in ZONE:
            resp.answer.append(dns.rrset.from_text(target, 60, "IN", rtype, *ZONE[(target, rtype)]))
        elif target not in NAMES:
            resp.set_rcode(dns.rcode.NXDOMAIN)
        return resp
    if (name, rtype) in ZONE:
        resp.answer.append(dns.rrset.from_text(name, 60, "IN", rtype, *ZONE[(name, rtype)]))
    elif name not in NAMES:
        resp.set_rcode(dns.rcode.NXDOMAIN)                # unknown name
    return resp                                            # known name, other type: NOERROR with no answer (NODATA)


@pytest.fixture
def dns_server():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
    except OSError:
        pytest.skip("cannot bind a local UDP socket")
    sock.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except (TimeoutError, OSError):
                continue
            reply = answer(dns.message.from_wire(data))
            if reply is not None:
                sock.sendto(reply.to_wire(), addr)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield sock.getsockname()[1]
    stop.set()
    thread.join(timeout=2)
    sock.close()


def make_resolver(port: int, timeout: float = 2.0) -> DnsResolver:
    r = DnsResolver(Settings(dns_nameservers=("127.0.0.1",), dns_timeout=timeout, dns_retry_pause=0.0))
    r._r.port = port                                       # point the real resolver at the local server
    return r


async def test_real_resolver_record_types(dns_server):
    r = make_resolver(dns_server)
    assert await r.resolve("www.example.test") == {"203.0.113.5", "2001:db8::5"}
    assert await r.resolve("nope.example.test") == set()                          # NXDOMAIN -> no addresses
    assert await r.query("example.test", "TXT") == ["v=spf1 include:_spf.mail.test +all"]   # chunks joined
    assert await r.query("example.test", "NS") == ["ns1.host.test"] and await r.query("example.test", "MX") == ["10 mail.example.test"]
    assert await r.query("example.test", "CAA") == ['0 issue "letsencrypt.org"']
    assert await r.cname("docs.example.test") == "gone.github.io" and await r.cname("www.example.test") is None
    assert await r.query("www.example.test", "MX") == []                          # NODATA


async def test_real_resolver_triage_and_dns_audit_end_to_end(dns_server):
    r = make_resolver(dns_server)
    scan = ScanResult(domain="example.test", subdomains=[
        SubdomainRecord(name=n) for n in ("www.example.test", "live.example.test", "docs.example.test", "gone.example.test", "x.wild.example.test")])
    await triage(scan, r, Settings(), probe=False)
    status = {s.name: s.dns_status for s in scan.subdomains}
    assert status == {"www.example.test": "resolved", "live.example.test": "resolved", "docs.example.test": "unresolved",
                      "gone.example.test": "unresolved", "x.wild.example.test": "wildcard"}
    assert scan.wildcard_enabled and scan.wildcard_ips == [WILDCARD_IP]
    await audit_dns(scan, r)
    spf = next(x for x in scan.dns if x.rtype == "SPF")
    assert spf.risk == "high" and "include:_spf.mail.test +all" in spf.value        # permissive SPF found through real TXT parsing
    docs = next(x for x in scan.dns if x.rtype == "CNAME")
    assert docs.value == "docs.example.test -> gone.github.io" and docs.risk == "high"
    assert next(s for s in scan.subdomains if s.name == "docs.example.test").tags == ["takeover-candidate"]
    assert not any("gone.example.test" in x.value for x in scan.dns)                # no CNAME: not a takeover candidate
    assert {x.value for x in scan.dns if x.rtype == "CAA"} == {'0 issue "letsencrypt.org"'}


# ---------------------------------------------------------------- failures must never look like "no such record"
async def test_lookup_separates_real_answers_from_failures(dns_server):
    r = make_resolver(dns_server, timeout=0.4)
    assert (await r.lookup("nope.example.test", "A")).status == "nxdomain"          # definite: does not exist
    assert (await r.lookup("www.example.test", "MX")).status == "nodata"            # definite: exists, no such record
    assert (await r.lookup("www.example.test", "A")).status == "ok"
    broken = await r.lookup("broken.example.test", "A")                             # SERVFAIL: we do NOT know
    assert broken.status == "error" and broken.error == "NoNameservers"
    silent = await r.lookup("silent.example.test", "A")                             # no reply at all: timeout
    assert silent.status == "error" and "Timeout" in silent.error
    assert (await r.lookup("bad..example.test", "A")).status == "nxdomain"          # malformed name cannot exist


async def test_transient_servfail_is_retried_and_recovers(dns_server):
    flaky_hits["n"] = 0
    r = make_resolver(dns_server, timeout=1.0)
    ips, error = await r.resolve_ex("flaky.example.test")
    assert ips == {"203.0.113.77"} and error is None and flaky_hits["n"] >= 2       # first answer failed, the retry worked


async def test_triage_marks_failed_lookups_unknown_not_unresolved(dns_server):
    r = make_resolver(dns_server, timeout=0.4)
    scan = ScanResult(domain="example.test", subdomains=[
        SubdomainRecord(name=n) for n in ("www.example.test", "nope.example.test", "broken.example.test", "silent.example.test")])
    await triage(scan, r, Settings(), probe=False)
    status = {s.name: s.dns_status for s in scan.subdomains}
    assert status == {"www.example.test": "resolved", "nope.example.test": "unresolved",
                      "broken.example.test": "unknown", "silent.example.test": "unknown"}
    health = scan.source_status["dns-resolution"]
    assert health.startswith("partial: 2 of 4 hostname lookups failed") and "unknown" in health


async def test_dns_audit_does_not_invent_missing_dmarc_when_the_lookup_failed(dns_server):
    r = make_resolver(dns_server, timeout=0.4)
    scan = ScanResult(domain="example.test", subdomains=[])
    await audit_dns(scan, r)
    by = {x.rtype: x for x in scan.dns}
    assert by["DMARC"].value == "(lookup failed)" and by["DMARC"].risk == "info"     # NOT "No DMARC policy" (medium)
    assert not any("No DMARC" in x.note for x in scan.dns)
    assert by["SPF"].risk == "high"                                                   # the other checks still ran for real
    assert scan.source_status["dns-audit"].startswith("partial: 1 of 5 record lookups failed (DMARC)")
