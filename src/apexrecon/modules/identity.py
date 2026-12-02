"""Module 4: Identity & Leak Profiler (official APIs only; every response validated by Pydantic).

* GitHub code search (APEXRECON_GITHUB_TOKEN): public code that mentions the domain, the owners of those
  repositories (developer handles), and secret patterns in the matched fragments. Secrets are NEVER stored in
  full: only the type and a masked value.
* Hunter.io (APEXRECON_HUNTER_KEY): the organization's email naming pattern (e.g. {first}.{last}).
* Have I Been Pwned (APEXRECON_HIBP_KEY): breach exposure counts for a domain YOU have verified in HIBP.
Individual email addresses are not stored. Forum scraping is deliberately not implemented (terms of service and
privacy risk).
"""
from __future__ import annotations

import re

from ..config import Settings
from ..http import HttpClient, SourceError, SourceSkipped
from ..models import Finding, ModuleResult
from ..schemas import GhRepoResp, GhResp, HunterResp
from .base import ReconModule

SECRET_PATTERNS = {
    "aws-access-key-id": re.compile(r"AKIA[0-9A-Z]{16}"),
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "github-token": re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    "slack-token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "generic-credential": re.compile(r"(?i)(?:api[_-]?key|secret|passwd|password|token)\s*[:=]\s*['\"][A-Za-z0-9/+_\-]{16,}['\"]"),
}


def mask(kind: str, secret: str) -> str:
    if kind == "private-key":
        return "[private key header]"
    return secret[:4] + "****" + secret[-2:] if len(secret) > 10 else "****"


async def github_code(domain: str, http: HttpClient, s: Settings) -> list[Finding]:
    if not s.github_token:
        raise SourceSkipped("no token (set APEXRECON_GITHUB_TOKEN)")
    data = await http.get_as(
        GhResp, "https://api.github.com/search/code", empty=GhResp(), params={"q": f'"{domain}"', "per_page": "30"},
        headers={"Authorization": f"Bearer {s.github_token}", "Accept": "application/vnd.github.text-match+json",
                 "X-GitHub-Api-Version": "2022-11-28"})
    out: list[Finding] = []
    handles: set[str] = set()
    for item in data.items:
        repo, where = item.repository.full_name, f"{item.repository.full_name}:{item.path}"
        out.append(Finding(kind="identity", value=item.html_url, source="github",
                           attrs={"type": "code-reference", "detail": where, "risk": "low"}))
        owner = item.repository.owner.login
        if owner and owner not in handles:
            handles.add(owner)
            out.append(Finding(kind="identity", value=owner, source="github",
                               attrs={"type": "developer-handle", "detail": f"owns {repo or 'a repository'} that mentions {domain}", "risk": "low"}))
        for m in item.text_matches:
            for kind, rx in SECRET_PATTERNS.items():
                hit = rx.search(m.fragment)
                if hit:
                    out.append(Finding(kind="identity", value=item.html_url, source="github",
                                       attrs={"type": "leak", "detail": f"possible {kind} {mask(kind, hit.group(0))} in {where}",
                                              "risk": "critical"}))
    return out


async def github_repos(domain: str, http: HttpClient, s: Settings) -> list[Finding]:
    """Keyless fallback: repositories whose README or description mention the domain (10 searches/minute unauthenticated).
    It finds repositories and their owners, but cannot read code, so there is no secret detection in this mode."""
    data = await http.get_as(
        GhRepoResp, "https://api.github.com/search/repositories", empty=GhRepoResp(),
        params={"q": f'"{domain}" in:readme,description', "per_page": "30"},
        headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    out: list[Finding] = []
    handles: set[str] = set()
    for repo in data.items:
        if not repo.html_url:
            continue
        out.append(Finding(kind="identity", value=repo.html_url, source="github",
                           attrs={"type": "code-reference", "detail": f"repository {repo.full_name} mentions {domain}", "risk": "low"}))
        owner = repo.owner.login
        if owner and owner not in handles:
            handles.add(owner)
            out.append(Finding(kind="identity", value=owner, source="github",
                               attrs={"type": "developer-handle", "detail": f"owns {repo.full_name}, which mentions {domain}", "risk": "low"}))
    return out


async def hunter(domain: str, http: HttpClient, s: Settings) -> list[Finding]:
    if not s.hunter_key:
        raise SourceSkipped("no key (set APEXRECON_HUNTER_KEY; there is no free keyless alternative for email patterns)")
    data = await http.get_as(HunterResp, "https://api.hunter.io/v2/domain-search", empty=HunterResp(),
                             params={"domain": domain, "api_key": s.hunter_key, "limit": "1"})
    if not data.data.pattern:
        return []
    total = data.meta.results
    return [Finding(kind="identity", value=f"{data.data.pattern}@{domain}", source="hunter",
                    attrs={"type": "email-pattern", "detail": f"{total} addresses known to Hunter" if total else "", "risk": "low"})]


async def hibp(domain: str, http: HttpClient, s: Settings) -> list[Finding]:
    if not s.hibp_key:
        raise SourceSkipped("no key (set APEXRECON_HIBP_KEY; the domain must be verified in your HIBP account)")
    data = await http.get_as(dict[str, list[str]], f"https://haveibeenpwned.com/api/v3/breacheddomain/{domain}",
                             empty={}, allow_404=True, headers={"hibp-api-key": s.hibp_key, "user-agent": s.user_agent})
    if not data:
        return []
    breaches = sorted({b for names in data.values() for b in (names or [])})
    return [Finding(kind="identity", value=f"{len(data)} addresses at {domain} appear in known breaches", source="hibp",
                    attrs={"type": "breach-exposure", "detail": "breaches: " + ", ".join(breaches[:10]), "risk": "medium"})]


class IdentityModule(ReconModule):
    name = "identity"

    async def run(self, domain: str, http: HttpClient, settings: Settings) -> ModuleResult:
        res = ModuleResult(module=self.name)
        keyless = " (keyless repository search: set APEXRECON_GITHUB_TOKEN for code search and secret detection)"
        github_fn, github_note = (github_code, "") if settings.github_token else (github_repos, keyless)
        for name, fn, note in (("github", github_fn, github_note), ("hunter", hunter, ""), ("hibp", hibp, "")):
            try:
                found = await fn(domain, http, settings)
                res.findings += found
                res.source_status[name] = f"ok: {len(found)} findings{note}"
            except SourceSkipped as e:
                res.source_status[name] = f"skipped: {e}"
            except SourceError as e:
                res.source_status[name] = f"failed: {e}"
        return res
