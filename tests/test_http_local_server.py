"""Exercises the REAL HttpClient (no mocks) against a tiny HTTP server on localhost.

Validates retries, Retry-After, 404 handling, empty and invalid bodies, redirect handling in status(),
size-capped streaming downloads, POST, and schema validation with real network I/O. No internet is used.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from apexrecon.config import Settings
from apexrecon.http import HttpClient, SourceError
from apexrecon.schemas import CrtRow

S = Settings(backoff_base=0, retries=3, timeout=5.0)
state = {"flaky": 0}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):          # keep test output quiet
        pass

    def _send(self, code, body=b"", ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/json":
            self._send(200, json.dumps({"ok": 1, "q": self.path}).encode())
        elif p == "/flaky":
            state["flaky"] += 1
            if state["flaky"] == 1:
                self._send(429, b"slow down", extra={"Retry-After": "0"})
            else:
                self._send(200, b'{"n": 2}')
        elif p == "/bad":
            self._send(500, b"boom")
        elif p == "/text":
            self._send(200, b"not json at all", "text/plain")
        elif p == "/empty":
            self._send(200, b"")
        elif p == "/forbidden":
            self._send(403, b"no")
        elif p == "/rows":
            self._send(200, json.dumps([{"name_value": "a.example.com", "not_before": None}, {"x": 1}]).encode())
        elif p == "/wrongshape":
            self._send(200, b'{"error": "nope"}')
        elif p == "/file":
            self._send(200, b"hello world", "application/octet-stream")
        elif p == "/big":
            self._send(200, b"x" * 5000, "application/octet-stream")
        else:
            self._send(404, b"missing")

    def do_HEAD(self):
        p = self.path
        if p == "/redirect":
            self._send(301, b"", extra={"Location": "/json"})
        elif p == "/ok":
            self._send(200)
        else:
            self._send(404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._send(200, json.dumps({"echo": json.loads(body)}).encode())


@pytest.fixture(scope="module")
def base():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


async def test_json_params_and_headers(base):
    async with HttpClient(S) as http:
        data = await http.get_json(f"{base}/json", params={"q": "%.example.com"})
        assert data["ok"] == 1 and "q=%25.example.com" in data["q"]


async def test_429_with_retry_after_is_retried_for_real(base):
    state["flaky"] = 0
    async with HttpClient(S) as http:
        assert await http.get_json(f"{base}/flaky") == {"n": 2}
    assert state["flaky"] == 2


async def test_failures_are_clean_source_errors(base):
    async with HttpClient(S) as http:
        with pytest.raises(SourceError, match="HTTP 500 after 3 attempts"):
            await http.get_json(f"{base}/bad")
        with pytest.raises(SourceError, match="HTTP 403"):
            await http.get_json(f"{base}/forbidden")                         # 4xx: no pointless retries
        with pytest.raises(SourceError, match="not valid JSON"):
            await http.get_json(f"{base}/text")
        with pytest.raises(SourceError, match="HTTP 404"):
            await http.get_json(f"{base}/nothing")
        assert await http.get_json(f"{base}/nothing", allow_404=True) is None
        assert await http.get_json(f"{base}/empty") is None                    # empty body means "no data"


async def test_connection_refused_is_a_source_error():
    async with HttpClient(S) as http:
        with pytest.raises(SourceError, match="after 3 attempts"):
            await http.get_json("http://127.0.0.1:9/never")


async def test_validated_getters_with_real_responses(base):
    async with HttpClient(S) as http:
        rows = await http.get_as(list[CrtRow], f"{base}/rows", empty=[])
        assert [r.name_value for r in rows] == ["a.example.com", ""] and rows[0].not_before == ""   # null tolerated
        with pytest.raises(SourceError, match="unexpected response format"):
            await http.get_as(list[CrtRow], f"{base}/wrongshape", empty=[])
        assert await http.get_as(list[CrtRow], f"{base}/empty", empty=["EMPTY"]) == ["EMPTY"]


async def test_status_does_not_follow_redirects(base):
    async with HttpClient(S) as http:
        assert await http.status(f"{base}/redirect") == 301                   # a redirect means "exists", must not be followed
        assert await http.status(f"{base}/ok") == 200 and await http.status(f"{base}/gone") == 404
        assert await http.status("http://127.0.0.1:9/") is None                # nothing listening


async def test_get_bytes_streams_with_a_size_cap(base):
    async with HttpClient(S) as http:
        assert await http.get_bytes(f"{base}/file", max_bytes=1000) == b"hello world"
        assert await http.get_bytes(f"{base}/big", max_bytes=1000) is None     # rejected by Content-Length
        assert await http.get_bytes(f"{base}/big", max_bytes=10_000) == b"x" * 5000
        assert await http.get_bytes(f"{base}/missing", max_bytes=1000) is None


async def test_post_json(base):
    async with HttpClient(S) as http:
        assert await http.post_json(f"{base}/echo", json={"a": [1, 2]}) == {"echo": {"a": [1, 2]}}
