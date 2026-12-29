"""Client configuration (fail closed, validated eagerly) and the bounded, no-redirect HTTPS transport."""
from __future__ import annotations

import http.client
import ipaddress
import json
import math
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TypeVar, Union
from urllib.parse import urlsplit

SDK_VERSION = "1.1.0"
_API_KEY = re.compile(r"[\x21-\x7E]{16,512}")
_LOOPBACK_NAMES = {"localhost"}

ApiKeySource = Union[str, Callable[[], str]]


class LicenChainConfigError(ValueError):
    """A programmer error in client configuration or call arguments. Never raised for remote outcomes."""


class TransportTimeout(Exception):
    """The request did not complete in time."""


class TransportError(Exception):
    """The request failed at the network level."""


@dataclass(frozen=True)
class HttpRequest:
    method: str
    url: str
    headers: Mapping[str, str] = field(repr=False)  # carries the Bearer key
    body: bytes | None = field(repr=False)


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


Transport = Callable[[HttpRequest, float, int], HttpResponse]


def check_api_key(value: object) -> str:
    if not isinstance(value, str) or not _API_KEY.fullmatch(value):
        raise LicenChainConfigError("api_key must be 16-512 printable ASCII characters without spaces")
    return value


def _is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class ClientConfig:
    origin: str
    api_key: ApiKeySource = field(repr=False)
    transport: Transport
    timeout: float
    max_response_bytes: int
    on_unauthorized: Callable[[], None] | None
    clock: Callable[[], datetime]

    @classmethod
    def create(cls, *, base_url: str, api_key: ApiKeySource, transport: Transport | None = None,
               timeout: float = 5.0, max_response_bytes: int = 16384,
               on_unauthorized: Callable[[], None] | None = None, allow_insecure_loopback: bool = False,
               clock: Callable[[], datetime] | None = None) -> ClientConfig:
        try:
            parts = urlsplit(base_url)
            host, port = parts.hostname, parts.port
        except (TypeError, ValueError, AttributeError) as error:
            raise LicenChainConfigError("base_url must be an absolute URL") from error
        if not host:
            raise LicenChainConfigError("base_url must be an absolute URL")
        loopback = parts.scheme == "http" and allow_insecure_loopback and _is_loopback(host)
        if parts.scheme != "https" and not loopback:
            raise LicenChainConfigError("base_url must use https")
        if parts.username or parts.password:
            raise LicenChainConfigError("base_url must not contain credentials")
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise LicenChainConfigError("base_url must be an origin without path, query or fragment")
        if isinstance(api_key, str):
            check_api_key(api_key)
        elif not callable(api_key):
            raise LicenChainConfigError("api_key must be a string or a provider callable")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 30:
            raise LicenChainConfigError("timeout must be between 0 and 30 seconds")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) \
                or not 1024 <= max_response_bytes <= 1_048_576:
            raise LicenChainConfigError("max_response_bytes must be between 1024 and 1048576")
        netloc = f"[{host}]" if ":" in host else host
        origin = f"{parts.scheme}://{netloc}" + (f":{port}" if port else "")
        return cls(origin, api_key, transport or urllib_transport, float(timeout), max_response_bytes,
                   on_unauthorized, clock or (lambda: datetime.now(timezone.utc)))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the Bearer key must only reach the issued origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102 - urllib API
        return None


# No proxy handler: like fetch, never hand the Bearer key to an environment-configured proxy.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
_CHUNK = 4096


def _read_bounded(response, max_bytes: int, deadline: float) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total <= max_bytes:
        if time.monotonic() >= deadline:
            raise TransportTimeout()
        # read1 returns as soon as any data arrives, so the deadline is re-checked at least once per socket timeout.
        reader = getattr(response, "read1", None) or response.read
        chunk = reader(min(_CHUNK, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def urllib_transport(request: HttpRequest, timeout: float, max_bytes: int) -> HttpResponse:
    """Standard-library transport: no redirects or proxies, at most ``max_bytes + 1`` bytes read, no error details
    kept. ``send`` additionally enforces one total deadline around any transport."""
    deadline = time.monotonic() + timeout
    req = urllib.request.Request(request.url, request.body, method=request.method, headers=dict(request.headers))
    try:
        with _OPENER.open(req, timeout=timeout) as response:
            return HttpResponse(response.status, dict(response.headers.items()), _read_bounded(response, max_bytes, deadline))
    except urllib.error.HTTPError as error:  # non-2xx, including unfollowed 3xx
        try:
            body = _read_bounded(error, max_bytes, deadline)
        except (OSError, http.client.HTTPException):
            body = b""
        return HttpResponse(error.code, dict(error.headers.items()) if error.headers else {}, body)
    except TimeoutError:
        raise TransportTimeout() from None
    except urllib.error.URLError as error:
        if isinstance(error.reason, TimeoutError):
            raise TransportTimeout() from None
        raise TransportError() from None
    except (OSError, http.client.HTTPException):
        raise TransportError() from None


@dataclass(frozen=True)
class HttpResult:
    """Transport outcome: kind is response, redirect, too_large, timeout, network or credential."""
    kind: str
    status: int = 0
    headers: Mapping[str, str] = field(default_factory=dict)
    text: str = ""
    invalid_utf8: bool = False


_SDK_HEADERS = {"authorization", "accept", "user-agent", "content-type"}
_T = TypeVar("_T")


class _DeadlineExceeded(Exception):
    pass


def _within(remaining: float, fn: Callable[[], _T]) -> _T:
    """Runs ``fn`` on a daemon thread and waits at most ``remaining`` seconds, so a stuck provider or a slow-drip
    server cannot hold the caller past the deadline. Nothing is started once the deadline has passed. An abandoned
    urllib worker stops at its own deadline plus at most one socket timeout (slow headers are bounded by http.client
    limits); custom transports must bound themselves using the ``timeout`` they are given."""
    if remaining <= 0:
        raise _DeadlineExceeded()
    box: dict[str, object] = {}
    done = threading.Event()

    def run() -> None:
        try:
            box["value"] = fn()
        except BaseException as error:  # noqa: BLE001 - re-raised in the caller
            box["error"] = error
        finally:
            done.set()

    threading.Thread(target=run, name="licenchain-sdk-request", daemon=True).start()
    if remaining <= 0 or not done.wait(remaining):
        raise _DeadlineExceeded()
    if "error" in box:
        raise box["error"]  # type: ignore[misc]
    return box["value"]  # type: ignore[return-value]


def send(config: ClientConfig, method: str, path: str, *, body: object = None,
         headers: Mapping[str, str] | None = None, reserve_attempt: Callable[[], bool] | None = None) -> HttpResult:
    """One HTTPS exchange under one total deadline covering the credential provider, the request and the body read."""
    deadline = time.monotonic() + config.timeout
    try:
        key = check_api_key(_within(deadline - time.monotonic(), config.api_key) if callable(config.api_key)
                            else config.api_key)
    except _DeadlineExceeded:
        return HttpResult("timeout")
    except Exception:  # noqa: BLE001 - provider failure or unusable secret: never call LicenChain
        return HttpResult("credential")
    request_headers = {k: v for k, v in (headers or {}).items() if k.lower() not in _SDK_HEADERS}
    request_headers.update({"Accept": "application/json", "Authorization": f"Bearer {key}",
                            "User-Agent": f"licenchain-sdk-python/{SDK_VERSION}"})
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    request = HttpRequest(method, config.origin + path, request_headers, data)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return HttpResult("timeout")  # never send after the deadline, even if the provider returned just in time
    def attempt() -> HttpResponse | HttpResult:
        if reserve_attempt is not None:
            try:
                if reserve_attempt() is not True:
                    return HttpResult("local_rate_limited")
            except Exception:  # never expose seller limiter failure
                return HttpResult("limiter_unavailable")
        left = deadline - time.monotonic()
        if left <= 0:
            return HttpResult("timeout")
        return config.transport(request, left, config.max_response_bytes)

    try:
        response = _within(remaining, attempt)
    except (TransportTimeout, _DeadlineExceeded):
        return HttpResult("timeout")
    except Exception:  # noqa: BLE001 - details can contain the URL; never surfaced
        return HttpResult("network")
    if isinstance(response, HttpResult):
        return response
    lowered = {k.lower(): v for k, v in response.headers.items()}
    if 300 <= response.status < 400:
        return HttpResult("redirect", response.status)
    if len(response.body) > config.max_response_bytes:
        return HttpResult("too_large", response.status)
    try:
        decoded = response.body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return HttpResult("response", response.status, lowered, response.body.decode("utf-8-sig", errors="replace"), True)
    return HttpResult("response", response.status, lowered, decoded)


def parse_json(text: str, *, strict: bool = False) -> object:
    if not text:
        return None
    try:
        value = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_pairs if strict else None)
        if strict:
            _validate_strict_json(value)
        return value
    except (ValueError, RecursionError):  # deeply nested input never escapes as an exception
        return None


def _validate_strict_json(value: object) -> None:
    if isinstance(value, str):
        value.encode("utf-8")  # escaped lone surrogates are not interoperable Unicode scalars
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    elif isinstance(value, dict):
        for key, child in value.items():
            _validate_strict_json(key)
            _validate_strict_json(child)
    elif isinstance(value, list):
        for child in value:
            _validate_strict_json(child)


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON property")
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise ValueError(name)


def retry_after_seconds(headers: Mapping[str, str], now: datetime) -> int | None:
    from email.utils import parsedate_to_datetime

    raw = (headers.get("retry-after") or "").strip()
    if not raw:
        return None
    if re.fullmatch(r"[0-9]{1,10}", raw):
        return min(3600, int(raw))
    try:
        at = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if now.tzinfo is None:
        return None
    if at.tzinfo is None:  # "-0000": an HTTP-date is always GMT
        at = at.replace(tzinfo=timezone.utc)
    return min(3600, max(0, -(-int((at - now).total_seconds() * 1000) // 1000)))
