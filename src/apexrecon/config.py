"""Runtime settings. API keys come from environment variables, never from code."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _env(*names: str) -> str | None:
    for n in names:
        if os.getenv(n):
            return os.getenv(n)
    return None


# Google retired most 2.x Gemini models for new accounts; these are tried in order unless APEXRECON_GEMINI_MODEL is set.
GEMINI_DEFAULT_MODELS = ("gemini-3.8-flash", "gemini-3.5-flash-lite", "gemini-3.6-flash")


@dataclass(frozen=True)
class Settings:
    # --- API keys (all optional; a source without its key is skipped and reported)
    vt_api_key: str | None = None
    otx_api_key: str | None = None
    github_token: str | None = None
    hunter_key: str | None = None
    serper_key: str | None = None   # free Google-results search API (2,500 free credits, no card)
    gemini_key: str | None = None
    shodan_key: str | None = None
    censys_key: str | None = None   # Censys Platform Personal Access Token (free accounts can look up hosts)
    hibp_key: str | None = None
    gemini_models: tuple[str, ...] = GEMINI_DEFAULT_MODELS
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"
    # --- networking
    concurrency: int = 5            # max simultaneous requests per API host
    timeout: float = 20.0
    retries: int = 4
    backoff_base: float = 1.0       # seconds; doubles each retry (x3 on HTTP 429)
    retry_pause: float = 6.0        # wait before the one automatic retry of a failed source
    wayback_timeout: float = 60.0
    dork_delay: float = 1.1         # pause between search-API queries (free tiers rate limit hard)
    dns_nameservers: tuple[str, ...] = ()
    dns_timeout: float = 5.0
    dns_concurrency: int = 50
    dns_attempts: int = 2           # a timeout or SERVFAIL is retried once before it counts as an error
    dns_retry_pause: float = 0.5
    probe_concurrency: int = 20
    # --- limits
    max_ips: int = 50
    censys_max_ips: int = 10        # each Censys host lookup uses account credits, so only the first few addresses are checked
    max_wayback: int = 3000
    max_routes: int = 500
    max_docs: int = 25
    max_doc_bytes: int = 5_000_000
    # --- opt-in activity (off by default)
    check_buckets: bool = False     # query cloud providers for each candidate bucket name
    fetch_docs: bool = False        # download archived documents to read their metadata
    user_agent: str = "ApexRecon/1.3 (passive OSINT; authorized-use-only)"

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            vt_api_key=_env("APEXRECON_VT_API_KEY"),
            otx_api_key=_env("APEXRECON_OTX_API_KEY"),
            github_token=_env("APEXRECON_GITHUB_TOKEN", "GITHUB_TOKEN"),
            hunter_key=_env("APEXRECON_HUNTER_KEY"),
            serper_key=_env("APEXRECON_SERPER_KEY"),
            gemini_key=_env("APEXRECON_GEMINI_KEY", "GEMINI_API_KEY"),
            shodan_key=_env("APEXRECON_SHODAN_KEY"),
            censys_key=_env("APEXRECON_CENSYS_KEY"),
            hibp_key=_env("APEXRECON_HIBP_KEY"),
            gemini_models=(m,) if (m := _env("APEXRECON_GEMINI_MODEL")) else GEMINI_DEFAULT_MODELS,
            ollama_url=_env("APEXRECON_OLLAMA_URL") or "http://localhost:11434",
            ollama_model=_env("APEXRECON_OLLAMA_MODEL") or "llama3.1",
        )
