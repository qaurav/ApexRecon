"""Shared async HTTP client: per-host concurrency limits, retries with backoff, Retry-After support."""
from __future__ import annotations

import asyncio
from typing import Any

import httpx
from pydantic import TypeAdapter, ValidationError

from .config import Settings

_RETRY_STATUS = (429, 500, 502, 503, 504)


# Some services enforce their own concurrency limit; exceeding it returns errors, so those hosts get a fixed limit.
HOST_LIMITS = {"api.platform.censys.io": 1}


class _HostLimits(dict[str, asyncio.Semaphore]):
    """One semaphore per host, created on first use with the host's own limit or the default."""

    def __init__(self, default: int):
        super().__init__()
        self._default = default

    def __missing__(self, host: str) -> asyncio.Semaphore:
        sem = self[host] = asyncio.Semaphore(HOST_LIMITS.get(host, self._default))
        return sem


class SourceError(Exception):
    """A data source failed after retries. Modules catch this so one bad source never kills a scan."""


class SourceSkipped(Exception):
    """A data source was intentionally not used (e.g. no API key configured)."""


class HttpClient:
    def __init__(self, settings: Settings):
        self._s = settings
        self._client = httpx.AsyncClient(timeout=settings.timeout, headers={"User-Agent": settings.user_agent},
                                         follow_redirects=True)
        self._sems = _HostLimits(settings.concurrency)

    async def __aenter__(self) -> "HttpClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()

    async def _json(self, method: str, url: str, *, params: Any = None, headers: dict[str, str] | None = None,
                    json: Any = None, allow_404: bool = False, timeout: float | None = None,
                    retries: int | None = None) -> Any:
        host = httpx.URL(url).host
        tries = retries or self._s.retries
        request_timeout = timeout if timeout else httpx.USE_CLIENT_DEFAULT
        last_err = "unknown error"
        async with self._sems[host]:
            for attempt in range(tries):
                wait = self._s.backoff_base * 2**attempt
                try:
                    r = await self._client.request(method, url, params=params, headers=headers, json=json,
                                                timeout=request_timeout)
                except httpx.TransportError as e:
                    last_err = f"{type(e).__name__}: {e}"
                else:
                    code = r.status_code
                    if code == 404 and allow_404:
                        return None
                    if code in _RETRY_STATUS:
                        last_err = f"HTTP {code}" + (" (rate limited)" if code == 429 else "")
                        ra = r.headers.get("Retry-After", "")
                        wait = max(wait * (3 if code == 429 else 1), int(ra) if ra.isdigit() else 0)
                    elif code >= 400:
                        raise SourceError(f"{host}: HTTP {code}")
                    elif not r.content.strip():
                        return None
                    else:
                        try:
                            return r.json()
                        except ValueError:
                            last_err = "response was not valid JSON"
                if attempt < tries - 1:
                    await asyncio.sleep(min(wait, 30))
        raise SourceError(f"{host}: {last_err} after {tries} attempts")

    async def get_json(self, url: str, *, params: Any = None, headers: dict[str, str] | None = None,
                       allow_404: bool = False, timeout: float | None = None, retries: int | None = None) -> Any:
        return await self._json("GET", url, params=params, headers=headers, allow_404=allow_404,
                                timeout=timeout, retries=retries)

    @staticmethod
    def _parse(url: str, raw: Any, tp: Any, empty: Any) -> Any:
        """Validate a decoded JSON payload against a Pydantic type; None (empty body / allowed 404) -> `empty`."""
        if raw is None:
            return empty
        try:
            return TypeAdapter(tp).validate_python(raw)
        except ValidationError as e:
            first = e.errors()[0]
            where = ".".join(str(x) for x in first["loc"]) or "root"
            raise SourceError(f"{httpx.URL(url).host}: unexpected response format at {where}: {first['msg']}") from e

    async def get_as(self, tp: Any, url: str, *, empty: Any, **kw: Any) -> Any:
        return self._parse(url, await self.get_json(url, **kw), tp, empty)

    async def post_as(self, tp: Any, url: str, *, empty: Any, **kw: Any) -> Any:
        return self._parse(url, await self.post_json(url, **kw), tp, empty)

    async def post_json(self, url: str, *, json: Any, headers: dict[str, str] | None = None,
                        timeout: float | None = None) -> Any:
        return await self._json("POST", url, json=json, headers=headers, timeout=timeout)

    async def status(self, url: str) -> int | None:
        """HTTP status of a HEAD request without following redirects; None if the host did not answer."""
        host = httpx.URL(url).host
        async with self._sems[host]:
            for attempt in range(2):
                try:
                    r = await self._client.request("HEAD", url, follow_redirects=False)
                except httpx.HTTPError:
                    return None
                if r.status_code in (429, 503) and attempt == 0:
                    await asyncio.sleep(min(self._s.backoff_base * 2, 5))
                    continue
                return r.status_code
        return None

    async def get_bytes(self, url: str, *, max_bytes: int) -> bytes | None:
        """Download at most max_bytes; None if missing, too large, or unreachable."""
        host = httpx.URL(url).host
        async with self._sems[host]:
            try:
                async with self._client.stream("GET", url) as r:
                    if r.status_code != 200:
                        return None
                    cl = r.headers.get("content-length", "")
                    if cl.isdigit() and int(cl) > max_bytes:
                        return None
                    buf = bytearray()
                    async for chunk in r.aiter_bytes():
                        buf += chunk
                        if len(buf) > max_bytes:
                            return None
                    return bytes(buf)
            except httpx.HTTPError:
                return None
