# ApexRecon

Passive-first, asynchronous OSINT reconnaissance and attack-surface monitoring for authorized security
assessments. It collects from public data sources, validates and de-noises the results, remembers every scan,
shows what changed, and writes executive-ready reports with an optional (local-first) AI summary.

**Authorized use only.** Only assess domains you own or have written permission to test.

## Install
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # add ".[pdf]" (or: pip install weasyprint) for PDF export
python -m pytest                 # 108 tests, no internet needed (mocks, plus real local DNS and HTTP servers)
```

## Typical engagement (matches the project plan, section 9)
```bash
echo "client.com" > scope.txt
apexrecon scan --target client.com --scope-file scope.txt --all --ai-summarize
apexrecon scan --target client.com --scope-file scope.txt --all        # later: what changed?
apexrecon delta  --target client.com
apexrecon export --scan-id 2 --format pdf                               # client report
apexrecon export --scan-id 2 --format targets                           # hosts.txt + ips.txt for Nmap (CDN IPs excluded)
apexrecon export --scan-id 2 --format burp                              # Burp Suite scope file
```

## Commands
| Command | Purpose |
|---|---|
| `scan` | Run modules, triage, DNS audit, enrichment; live progress bar; store results |
| `history` | List stored scans |
| `delta` | Added / removed / changed assets between two scans (new = red, source-failure aware) |
| `export` | `html`, `pdf`, `json`, `csv`, `targets` (Nmap lists), `burp` (scope JSON) |
| `summarize` | AI executive summary (`--provider ollama` local, or `gemini` redacted) |
| `dorks` | Print search dorks with manual links (no key needed) |

## Modules and data sources
| Module | What it does | Sources (key needed?) |
|---|---|---|
| `infra` (1) | Subdomains, registration data | crt.sh, Certspotter, urlscan.io, AlienVault OTX, VirusTotal (key), RDAP domain |
| `web` (2) | Notable routes, cloud buckets | Wayback CDX (server-side filtered), S3 / GCS / Azure candidates |
| `docs` (3) | Document metadata | Wayback index + search API (key); metadata read from the archived copy |
| `identity` (4) | Code references, handles, leaks, email pattern, breaches | GitHub (token), Hunter (key), HIBP (key) |
| `dorks` (5) | Exposure queries by category and risk | Serper (key) |
| triage | Wildcard DNS detection, resolution, optional HEAD probe | DNS |
| DNS audit | NS/MX/SPF/DMARC/CAA quality, dangling CNAME and takeover candidates | DNS |
| IP enrichment | RDAP, ASN (Team Cymru), CDN detection, ports/services | InternetDB; Shodan and Censys (keys) |

Every source reports `ok / skipped / failed` in the **Source health** table, so a missing key or a rate limit is
never silent. Every third-party response is validated with Pydantic v2 (`schemas.py`).

## What touches what
| Activity | Contacts | Default |
|---|---|---|
| Collection (all modules) | third-party databases and archives only | on |
| Triage and DNS audit | your DNS resolver (may reach the target's name servers) | on (`--no-resolve`) |
| `--probe` HTTP HEAD | **the target's web servers** | off |
| `--check-buckets` | cloud providers (one HEAD per candidate name; contents never read) | off |
| `--fetch-docs` | web.archive.org archived copies (never the target) | off |

## Environment variables (all optional)
`APEXRECON_OTX_API_KEY`, `APEXRECON_VT_API_KEY`, `APEXRECON_SERPER_KEY`, `APEXRECON_SHODAN_KEY`, `APEXRECON_CENSYS_KEY`,
`GEMINI_API_KEY`, `APEXRECON_GITHUB_TOKEN`, `APEXRECON_HUNTER_KEY`, `APEXRECON_HIBP_KEY`, `APEXRECON_GEMINI_MODEL`,
`APEXRECON_OLLAMA_URL` (default http://localhost:11434), `APEXRECON_OLLAMA_MODEL`. See `apexrecon.env.example`.

## Requirements traceability (project plan -> implementation)
| Plan requirement | Implementation | Note |
|---|---|---|
| Typer CLI: `scan`, `delta`, `export`, `--all`, `--ai-summarize` | `cli.py` | plus `history`, `summarize`, `dorks` |
| Rich spinners, progress bars, tables | `cli.py` (live progress bar, tables) | |
| AsyncIO + semaphore per-host limits, rate limiting | `http.py` (per-host semaphores, retry/backoff, Retry-After), `config.py` | |
| Module 1: crt.sh, OTX, VirusTotal, RDAP | `modules/infra.py`, `enrich.py` | |
| Module 1: Shodan/Censys | `enrich.py` (InternetDB free; Shodan and Censys with keys) | |
| Module 1: ASN metadata, WHOIS/RDAP contacts | Team Cymru ASN, RDAP domain + IP | registries usually redact personal contacts |
| Module 2: Wayback CDX, static filter, API routes, admin panels | `modules/web.py`, `risk.py` | crawler traps removed |
| Module 2: bucket permutations (S3, Azure, GCP) | `modules/web.py` | opt-in checks (`--check-buckets`) |
| Module 3: discover pdf/docx/xlsx, parse in memory, usernames, paths, software, printers | `modules/docs.py`, `metadata.py` | `pypdf` + zip/XML parsing instead of PyPDF2/python-docx (smaller attack surface) |
| Module 4: GitHub code search, secret flags, handles | `modules/identity.py` | secrets masked |
| Module 4: Hunter.io email structure, breach check | Hunter pattern, HIBP breach exposure | individual emails not stored |
| Module 4: scrape public forums | **intentionally not implemented** | terms-of-service and privacy risk |
| Module 5: dork strings, categories, risk | `modules/dorks.py` | official search APIs |
| Module 5: rotating proxy scrapers | **intentionally not implemented** | violates search-engine terms; replaced by official APIs |
| Triage: wildcard DNS detection, HEAD checks | `triage.py` | nested zones, multiple probes |
| SQLite + SQLAlchemy 2.0 schema | `db.py` (targets, scans, subdomains, ip_assets, cloud_buckets, discovered_routes, documents, identity_findings, dns_records, dork_hits) | auto-upgrades older databases |
| Delta engine (added / removed / unchanged, red) | `delta.py`, `cli.py` | source-failure aware |
| AI synthesis (Gemini or Ollama), system prompt | `ai.py` | redaction, injection-safe, reference check |
| Pydantic v2 validation of API payloads | `schemas.py`, `http.get_as` | |
| Jinja2 + WeasyPrint HTML/PDF, JSON | `export.py`, `report_template.py` | plus CSV, targets, Burp |
| Hand-off to Nmap / Burp | `export --format targets / burp` | |

## Design and safety decisions
* **Scope enforcement:** `--scope-file` refuses out-of-scope targets.
* **Active steps are opt-in** and documented above.
* **Secrets are never stored in full;** only the type and a masked value. Only email *patterns* and breach counts are kept.
* **AI layer:** local by default; external providers get redacted data; scan data is treated as untrusted input; hostnames
  in the summary that are not in the scan data are flagged.
* **Reports** escape all scan-derived text (HTML and AI output).
* **Honest delta:** a change is only "confirmed" if the relevant source worked in both scans; otherwise it is "unverified".
* **Takeover findings are candidates** to verify manually, not confirmed vulnerabilities.

## API keys: what each one unlocks
Copy `apexrecon.env.example` to `~/.apexrecon.env`, fill in the keys you have, `chmod 600` it, and load it with
`set -a; source ~/.apexrecon.env; set +a` before scanning. The Source health table shows which sources are active.

| Variable | Unlocks | Cost |
|---|---|---|
| `APEXRECON_OTX_API_KEY` | AlienVault OTX passive DNS (anonymous access is rate limited) | Free |
| `APEXRECON_VT_API_KEY` | VirusTotal subdomains | Free tier |
| `APEXRECON_SERPER_KEY` | Search dorks and document discovery (real Google results, supports `site:` and `ext:`) | 2,500 free credits, no card |
| `APEXRECON_SHODAN_KEY` | Ports and services for non-CDN addresses | Account dependent |
| `APEXRECON_CENSYS_KEY` | Ports and services (Censys Platform Personal Access Token, one key) | Free account works |
| `GEMINI_API_KEY` | Hosted AI summaries (local Ollama needs no key) | Free tier |
| `APEXRECON_GITHUB_TOKEN` | Adds code search and leaked-secret detection | Free (works without it, see below) |
| `APEXRECON_HUNTER_KEY` | Email naming pattern | No free alternative |
| `APEXRECON_HIBP_KEY` | Breach exposure (domains you verified in HIBP) | No free alternative |

**Free fallbacks built in:** GitHub falls back to keyless repository search (repositories and developer handles, but no
secret detection). IP exposure data comes from the free Shodan InternetDB even without a Shodan or Censys key.
Censys lookups run one at a time (the free-account limit) and are limited to the first 10 addresses per scan to protect
your credits.

## Changelog
**1.4.0**
* **Simplified keys:** Brave and Google search support removed; Serper is the single search provider
  (`APEXRECON_SERPER_KEY`). Censys now uses one key (`APEXRECON_CENSYS_KEY`, a Personal Access Token) with the current
  Censys Platform API, one request at a time, at most 10 addresses per scan. The old ,
  `APEXRECON_GOOGLE_KEY`, `APEXRECON_GOOGLE_CX`, `APEXRECON_CENSYS_ID` and `APEXRECON_CENSYS_SECRET` are no longer read.
**1.3.0**
* **Free search provider:** Serper (serper.dev, 2,500 free credits, no card) for dorks and document discovery.
* **Keyless GitHub fallback:** repository search when no token is set (repositories and developer handles).
* **Historical origin candidates:** addresses that passive DNS saw for a host but that no host resolves to now are enriched
  (RDAP, ASN, InternetDB, Shodan/Censys), labelled historical, and flagged as a *possible origin server behind the CDN* when
  cached data shows web ports or hostnames of the target. Passive only: whether the server still answers is for an
  authorized tester to verify.
* **Gemini:** default model updated, and unavailable models fall through a fallback chain automatically
  (`APEXRECON_GEMINI_MODEL` forces one).
* Clearer skip messages that name the free alternative for each missing key.
**1.2.2**
* DNS honesty: a lookup that fails (timeout, SERVFAIL) is no longer treated as "no such record". Hosts become `unknown`
  (not `unresolved`), and the DNS audit reports the check as unknown instead of inventing "No SPF record" or
  "No DMARC policy" findings. Transient failures are retried once. Takeover candidates are only reported on a definite answer.
* New source health lines: `dns-resolution`, `dns-audit` (ok or partial), `rdap-ip`, `asn-lookup`, `internetdb`, `shodan`,
  `censys`. Partial sources count as unreliable in the delta engine, and `unknown` DNS status is never reported as a change.
* urlscan.io falls back to the exact page-domain query when the broad query finds nothing.
* Display: compact host table (hostnames never wrap, short columns never split words, no HTTP column without probe data),
  and long details are shortened at a word boundary.
**1.2.1** (final hardening, no feature changes)
* Static analysis clean: ruff (errors, undefined names, unused code, bug patterns) and mypy report no issues.
* Response schemas rewritten with standard `Annotated` types (valid for type checkers and editors).
* Explicit `strict=True` on every `zip()` over aligned results; guarded database row lookups.
* New tests run the REAL DNS resolver and the REAL HTTP client against local servers (retries, Retry-After, redirects,
  size caps, TXT chunk joining, CNAME, NXDOMAIN, wildcard and takeover detection end to end).
**1.2.0**
* DNS and email-security audit (NS, MX, SPF, DMARC, CAA), dangling-CNAME and subdomain-takeover candidates.
* ASN, CDN and registrar data; Shodan and Censys with keys; HIBP breach exposure; GitHub developer handles.
* Documents also discovered via search APIs; UNC/printer paths and OS account names from metadata.
* Pydantic validation of every third-party response; Wayback queries filtered on the server for interesting URLs.
* Live progress bar; cleaner host table (CDN-aware, sorted); exports: CSV, Nmap target lists, Burp scope.
* "new-cert" tag for hosts whose first certificate is under 30 days old; urlscan result counts shown; delta warnings only
  for failed sources that actually contribute.
**1.1.0** source-failure-aware delta, retries, route-noise fixes, CDN detection, `delta --full`.
**1.0.0** all five modules, triage, delta, reports, AI summary.

## Adding a module
Subclass `ReconModule` in `src/apexrecon/modules/`, return `ModuleResult(findings, source_status)`, register it in
`modules/__init__.py`. Findings of kind `subdomain | route | bucket | document | identity | dork_hit | domain_info` are
merged and stored automatically.

## Known limits
* Free API tiers rate-limit hard (OTX, Certspotter, GitHub, urlscan). Add keys where offered.
* Wayback and crt.sh can be slow or error under load; retries are built in.
* Search APIs and Gemini model names change over time; override with the environment variables above.
* Findings are leads for validation, not confirmed vulnerabilities.
