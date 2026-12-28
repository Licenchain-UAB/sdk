"""Real urllib transport against a local HTTP server (REAL local transport, no LicenChain involved)."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from licenchain._http import ClientConfig, LicenChainConfigError, parse_json, retry_after_seconds, send

KEY = "synthetic-seller-api-key-0123456789"
HITS: list[str] = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:  # keep test output clean; never log requests
        pass

    def _reply(self, status: int, body: bytes = b"{}", headers: dict | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        HITS.append(self.path)
        if self.path == "/redirect":
            return self._reply(302, b"", {"Location": "/elsewhere"})
        if self.path == "/big":
            return self._reply(200, b"x" * 5000)
        if self.path == "/slow":
            time.sleep(1.0)
        if self.path == "/drip":  # each byte arrives inside the per-socket timeout, the whole body does not
            self.send_response(200)
            self.send_header("Content-Length", "40")
            self.end_headers()
            for _ in range(40):
                try:
                    self.wfile.write(b"x")
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.15)
            return
        if self.path == "/echo":
            return self._reply(200, (self.headers.get("Authorization") or "").encode())
        self._reply(200)


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def config(base: str, **extra) -> ClientConfig:
    return ClientConfig.create(base_url=base, api_key=extra.pop("api_key", KEY), allow_insecure_loopback=True, **extra)


def test_bearer_key_reaches_only_the_issued_origin(server) -> None:
    result = send(config(server), "GET", "/echo")
    assert (result.kind, result.status, result.text) == ("response", 200, f"Bearer {KEY}")


def test_redirects_are_never_followed(server) -> None:
    HITS.clear()
    result = send(config(server), "GET", "/redirect")
    assert (result.kind, result.status) == ("redirect", 302)
    assert HITS == ["/redirect"], "the redirect target must not be requested"


def test_oversized_body_timeout_and_network_failures(server) -> None:
    assert send(config(server, max_response_bytes=1024), "GET", "/big").kind == "too_large"
    assert send(config(server, timeout=0.2), "GET", "/slow").kind == "timeout"
    assert send(config("http://127.0.0.1:9"), "GET", "/x").kind == "network"


def test_credential_provider_failures_never_send(server) -> None:
    HITS.clear()

    def broken() -> str:
        raise RuntimeError("vault down")

    assert send(config(server, api_key=broken), "GET", "/x").kind == "credential"
    assert send(config(server, api_key=lambda: "bad key"), "GET", "/x").kind == "credential"
    assert HITS == []


def test_one_total_deadline_covers_provider_and_slow_drip_body(server) -> None:
    HITS.clear()
    started = time.monotonic()
    assert send(config(server, timeout=0.5, api_key=lambda: (time.sleep(3), KEY)[1]), "GET", "/x").kind == "timeout"
    assert send(config(server, timeout=0.5), "GET", "/drip").kind == "timeout"
    assert time.monotonic() - started < 2.5
    assert HITS == ["/drip"], "a timed-out credential provider must not send"


def test_sdk_headers_cannot_be_overridden_and_key_never_in_repr(server) -> None:
    for name in ("Authorization", "authorization", "AUTHORIZATION"):
        result = send(config(server), "GET", "/echo", headers={name: "Bearer attacker", "X-Trace": "t"})
        assert result.text == f"Bearer {KEY}"
    seen: list = []

    def capture(request, timeout, max_bytes):
        seen.append(request)
        raise OSError("boom")

    cfg = config(server, transport=capture)
    assert send(cfg, "GET", "/x").kind == "network"
    assert KEY not in repr(cfg) and KEY not in repr(seen[0]) and KEY not in str(seen[0])


@pytest.mark.parametrize("bad", [
    {"base_url": "http://example.com", "api_key": KEY},
    {"base_url": "https://example.com/path", "api_key": KEY},
    {"base_url": "https://example.com", "api_key": "synthetic-key-with-\u00e9-non-ascii"},
    {"base_url": "https://example.com", "api_key": 42},
    {"base_url": "https://user:pass@example.com", "api_key": KEY},
    {"base_url": "not a url", "api_key": KEY},
    {"base_url": "https://example.com", "api_key": "short"},
    {"base_url": "https://example.com", "api_key": KEY, "timeout": 0},
    {"base_url": "https://example.com", "api_key": KEY, "max_response_bytes": 10},
])
def test_configuration_fails_closed(bad) -> None:
    with pytest.raises(LicenChainConfigError):
        ClientConfig.create(**bad)


def test_retry_after() -> None:
    now = datetime(2027, 3, 1, 12, tzinfo=timezone.utc)
    assert retry_after_seconds({"retry-after": "\u0661\u0662\u0660"}, now) is None
    assert retry_after_seconds({"retry-after": "Mon, 01 Mar 2027 12:00:30 -0000"}, now) == 30
    assert retry_after_seconds({"retry-after": "Mon, 01 Mar 2027 12:00:30 GMT"}, now.replace(tzinfo=None)) is None
    assert retry_after_seconds({"retry-after": "17"}, now) == 17
    assert retry_after_seconds({"retry-after": "999999"}, now) == 3600
    assert retry_after_seconds({"retry-after": "Mon, 01 Mar 2027 12:00:30 GMT"}, now) == 30
    assert retry_after_seconds({"retry-after": "soon"}, now) is None
    assert retry_after_seconds({}, now) is None


def test_parse_json_matches_json_parse() -> None:
    assert parse_json('{"a":1}') == {"a": 1}
    for bad in ('{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}', "", "{"):
        assert parse_json(bad) is None
