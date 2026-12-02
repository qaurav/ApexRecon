"""DNS and email-security audit, plus subdomain-takeover candidates. Uses DNS queries only.

* NS / MX / CAA records of the domain, and SPF / DMARC policy quality (spoofing risk).
* Dangling CNAMEs: a hostname that does not resolve but still has a CNAME to a third-party service whose
  target no longer resolves. If the service is one that allows claiming unused names, an attacker may be able
  to take over the hostname. These are CANDIDATES to verify manually, not confirmed takeovers.
"""
from __future__ import annotations

import asyncio
import re

from .models import DnsRecord, ScanResult
from .triage import DnsAnswer, Resolver, resolve_status

_TAKEOVER_SERVICES = {
    "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "azurewebsites.net": "Azure App Service", "cloudapp.net": "Azure Cloud Services",
    "cloudapp.azure.com": "Azure", "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob Storage", "s3.amazonaws.com": "Amazon S3",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk", "netlify.app": "Netlify", "surge.sh": "Surge",
    "bitbucket.io": "Bitbucket", "ghost.io": "Ghost", "pantheonsite.io": "Pantheon", "readme.io": "Readme",
    "zendesk.com": "Zendesk", "myshopify.com": "Shopify", "wordpress.com": "WordPress.com",
    "unbouncepages.com": "Unbounce", "helpscoutdocs.com": "Help Scout", "statuspage.io": "Statuspage",
    "cargocollective.com": "Cargo",
}
MAX_CNAME_CHECKS = 100


def takeover_service(target: str) -> str | None:
    t = target.lower().rstrip(".")
    if "s3-website" in t and t.endswith("amazonaws.com"):
        return "Amazon S3 website"
    return next((name for suffix, name in _TAKEOVER_SERVICES.items() if t == suffix or t.endswith("." + suffix)), None)


def spf_record(txt: list[str], domain: str) -> list[DnsRecord]:
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if not spf:
        return [DnsRecord(rtype="SPF", value="(none)", risk="medium",
                          note="No SPF record: receivers cannot tell which servers may send mail for this domain, which makes spoofing easier")]
    if len(spf) > 1:
        return [DnsRecord(rtype="SPF", value=spf[0], risk="medium", note="Multiple SPF records: this is invalid and receivers may ignore SPF")]
    rec = spf[0]
    m = re.search(r"([+?~-]?)all\b", rec)
    qualifier = m.group(1) if m else None
    verdict = {"+": ("high", "SPF ends in +all: ANY server is authorized to send mail as this domain"),
               "?": ("medium", "SPF ends in ?all (neutral): it gives no protection against spoofing"),
               "~": ("low", "SPF ends in ~all (softfail): spoofed mail is marked but usually still delivered"),
               "-": ("info", "SPF ends in -all (hardfail): strict policy"),
               "": ("info", "SPF ends in all with no qualifier (treated as +all)")}
    if qualifier is None:
        return [DnsRecord(rtype="SPF", value=rec, risk="info", note="SPF has no 'all' mechanism (may use redirect=)")]
    risk, note = verdict[qualifier]
    if qualifier == "":
        risk, note = "high", "SPF 'all' without a qualifier means +all: ANY server may send mail as this domain"
    return [DnsRecord(rtype="SPF", value=rec, risk=risk, note=note)]


def dmarc_record(txt: list[str]) -> list[DnsRecord]:
    rec = next((t for t in txt if t.lower().startswith("v=dmarc1")), None)
    if rec is None:
        return [DnsRecord(rtype="DMARC", value="(none)", risk="medium",
                          note="No DMARC policy: receivers have no instruction on how to treat spoofed mail from this domain")]
    m = re.search(r"\bp=(\w+)", rec, re.I)
    policy = (m.group(1).lower() if m else "none")
    risk, note = {"none": ("medium", "DMARC policy is p=none (monitor only): spoofed mail is not blocked"),
                  "quarantine": ("info", "DMARC policy p=quarantine"), "reject": ("info", "DMARC policy p=reject (strictest)")}.get(
        policy, ("low", f"Unrecognized DMARC policy p={policy}"))
    return [DnsRecord(rtype="DMARC", value=rec, risk=risk, note=note)]


async def _lookup(resolver: Resolver, name: str, rtype: str) -> DnsAnswer:
    lookup = getattr(resolver, "lookup", None)
    if lookup is not None:
        return await lookup(name, rtype)                              # type: ignore[no-any-return]
    values = await resolver.query(name, rtype)                        # type: ignore[attr-defined]  # simple test doubles
    return DnsAnswer(values, "ok" if values else "nodata")


def _unknown(rtype: str, answer: DnsAnswer) -> DnsRecord:
    return DnsRecord(rtype=rtype, value="(lookup failed)", risk="info",
                     note=f"The DNS lookup failed ({answer.error or 'error'}), so this could not be verified. Re-run the scan to complete it")


async def audit_dns(scan: ScanResult, resolver: Resolver) -> None:
    if getattr(resolver, "lookup", None) is None and getattr(resolver, "query", None) is None:
        return                              # resolver without record-type support (e.g. a very simple test double)
    domain = scan.domain
    ns, mx, txt, caa, dmarc = await asyncio.gather(
        _lookup(resolver, domain, "NS"), _lookup(resolver, domain, "MX"), _lookup(resolver, domain, "TXT"),
        _lookup(resolver, domain, "CAA"), _lookup(resolver, f"_dmarc.{domain}", "TXT"))
    failed: list[str] = []

    def check(rtype: str, answer: DnsAnswer) -> bool:
        """True if the answer is usable. A failed lookup becomes an 'unknown' record, never a 'missing record' finding."""
        if answer.status == "error":
            failed.append(rtype)
            records.append(_unknown(rtype, answer))
            return False
        return True

    records: list[DnsRecord] = []
    if check("NS", ns):
        records += [DnsRecord(rtype="NS", value=v) for v in sorted(ns.values)]
    if check("MX", mx):
        records += [DnsRecord(rtype="MX", value=v) for v in sorted(mx.values)]
        if not mx.values:
            records.append(DnsRecord(rtype="MX", value="(none)", note="No MX records: this domain does not receive email directly (or mail is configured elsewhere)"))
    if check("SPF", txt):
        records += spf_record(txt.values, domain)
    if check("DMARC", dmarc):
        records += dmarc_record(dmarc.values)
    if check("CAA", caa):
        records += [DnsRecord(rtype="CAA", value=v) for v in sorted(caa.values)] or [
            DnsRecord(rtype="CAA", value="(none)", risk="low", note="No CAA record: any certificate authority may issue certificates for this domain")]

    cname_failures = 0
    if getattr(resolver, "lookup", None) is not None or getattr(resolver, "cname", None) is not None:
        candidates = [s for s in scan.subdomains if s.dns_status == "unresolved"][:MAX_CNAME_CHECKS]
        answers = await asyncio.gather(*(_cname_lookup(resolver, s.name) for s in candidates))
        for sub, answer in zip(candidates, answers, strict=True):
            if answer.status == "error":
                cname_failures += 1
                continue
            if not answer.values:
                continue
            target = answer.values[0].lower()
            sub.cname = target
            target_ips, target_error = await resolve_status(resolver, target)
            if target_error:
                cname_failures += 1         # cannot tell whether the target exists: never call it dangling
                continue
            if target_ips:
                continue                    # the CNAME target still resolves: not dangling
            service = takeover_service(target)
            if service:
                if "takeover-candidate" not in sub.tags:
                    sub.tags.append("takeover-candidate")
                records.append(DnsRecord(rtype="CNAME", value=f"{sub.name} -> {target}", risk="high",
                                         note=f"Dangling CNAME to {service}: the target does not resolve. If {service} lets anyone claim unused names, "
                                              "this hostname could be taken over. Verify manually before reporting"))
            else:
                records.append(DnsRecord(rtype="CNAME", value=f"{sub.name} -> {target}", risk="medium",
                                         note="Dangling CNAME: the target does not resolve. Remove the record if it is no longer needed"))

    scan.dns = records
    issues = sum(1 for r in records if r.risk in ("medium", "high", "critical"))
    if failed or cname_failures:
        parts = ([f"{len(failed)} of 5 record lookups failed ({', '.join(failed)})"] if failed else []) + \
                ([f"{cname_failures} CNAME check(s) failed"] if cname_failures else [])
        scan.source_status["dns-audit"] = ("partial: " + "; ".join(parts) +
                                           ". Affected checks are marked unknown, not reported as missing; re-run to complete")
    else:
        scan.source_status["dns-audit"] = f"ok: {len(records)} records, {issues} issues"


async def _cname_lookup(resolver: Resolver, name: str) -> DnsAnswer:
    if getattr(resolver, "lookup", None) is not None:
        return await _lookup(resolver, name, "CNAME")
    target = await resolver.cname(name)                               # type: ignore[attr-defined]  # simple test doubles
    return DnsAnswer([target] if target else [], "ok" if target else "nodata")
