"""AWS Lambda adapter for ``licenchain-sdk`` (API Gateway HTTP API v2 / Function URL events).

Thin glue only: verification, HTTP and signatures live in the SDK. Your IAM (e.g. a JWT authorizer) authenticates the
caller and your records supply the licence and expectation; your policy hook makes the final decision (seats, roles).
"""
from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from licenchain import (
    MAX_WEBHOOK_BYTES, LicenceIssuedHandler, LicenChainClient, LicenChainConfigError, VerifiedLicence,
    VerifyExpectation, VerifyResult, WebhookResponse,
)

LambdaEvent = Mapping[str, Any]
LambdaResponse = dict[str, Any]
_PRIVATE = {"Content-Type": "application/json", "Cache-Control": "private, no-store"}


class CachedSecret:
    """A bounded, thread-safe in-memory secret provider (e.g. AWS Secrets Manager); never logs values.

    One fetch runs at a time; other callers wait at most ``wait_seconds``. Failure propagates without serving a stale
    key, with a separate failure backoff. Wire ``invalidate_on_unauthorized`` to the SDK's 401 hook, not the manual
    ``invalidate``: the first 401 allows a next-request refresh and subsequent 401s cannot invalidate again during
    the per-provider cooldown (default 60 seconds). TTL and failure backoff remain independent.
    """

    def __init__(self, fetch: Callable[[], str], *, ttl_seconds: float = 300.0, wait_seconds: float = 5.0,
                 failure_backoff_seconds: float = 5.0, unauthorized_refresh_seconds: float = 60.0) -> None:
        if (not callable(fetch) or not 0 < ttl_seconds <= 3600 or not 0 < wait_seconds <= 60
                or not 0 <= failure_backoff_seconds <= 300 or not 1 <= unauthorized_refresh_seconds <= 3600):
            raise LicenChainConfigError("fetch must be callable; ttl (0, 3600], wait (0, 60], backoff [0, 300], unauthorized refresh [1, 3600] seconds")
        self._fetch, self._ttl, self._wait, self._backoff = fetch, ttl_seconds, wait_seconds, failure_backoff_seconds
        self._unauthorized_refresh = unauthorized_refresh_seconds
        self._lock = threading.Lock()
        self._state_lock = threading.Lock()  # never held across a remote fetch
        self._cached: tuple[str, float] | None = None
        self._failed_until = 0.0
        self._next_unauthorized_refresh = float("-inf")
        self._unauthorized_refresh_pending = False
        self._fetching = False

    def __call__(self) -> str:
        with self._state_lock:
            cached = self._cached
            if cached is not None and time.monotonic() < cached[1]:
                return cached[0]
        if not self._lock.acquire(timeout=self._wait):
            raise TimeoutError("secret fetch in progress")
        try:
            with self._state_lock:
                cached = self._cached
                if cached is not None and time.monotonic() < cached[1]:
                    return cached[0]
                now = time.monotonic()
                if now < self._failed_until:
                    raise RuntimeError("secret store recently failed")
                self._fetching = True
                if self._unauthorized_refresh_pending:  # bound actual reads, even after an idle interval
                    self._unauthorized_refresh_pending = False
                    self._next_unauthorized_refresh = now + self._unauthorized_refresh
            try:
                value = self._fetch()
            except Exception:
                with self._state_lock:
                    self._cached = None
                    self._failed_until = time.monotonic() + self._backoff
                raise
            with self._state_lock:
                self._cached = (value, time.monotonic() + self._ttl)
                self._failed_until = 0.0
            return value
        finally:
            with self._state_lock:
                self._fetching = False
            self._lock.release()

    def invalidate(self) -> None:
        """Explicit operator action: clear the cached value; never wait for the remote fetch."""
        with self._state_lock:
            self._cached = None

    def invalidate_on_unauthorized(self) -> None:
        """Bounded SDK 401 hook. Does not retry the failed request or expose the credential."""
        with self._state_lock:
            now = time.monotonic()
            if self._unauthorized_refresh_pending or now < self._next_unauthorized_refresh:
                return
            if self._fetching:  # an in-flight fresh read is already shared
                self._next_unauthorized_refresh = now + self._unauthorized_refresh
                return
            self._unauthorized_refresh_pending = True
            self._cached = None

    def __repr__(self) -> str:
        return "CachedSecret(<hidden>)"


def secrets_manager_secret(secret_id: str, *, client: Any = None, ttl_seconds: float = 300.0,
                           unauthorized_refresh_seconds: float = 60.0) -> CachedSecret:
    """``CachedSecret`` reading a SecretString from AWS Secrets Manager. ``boto3`` is imported lazily (it ships with the
    Lambda Python runtime) and is not a dependency of this package."""
    holder: list[Any] = [client]

    def fetch() -> str:
        if holder[0] is None:  # one client per container, with short timeouts (not boto3's 60 s defaults)
            import boto3  # noqa: PLC0415 - optional, only when used
            from botocore.config import Config  # noqa: PLC0415
            holder[0] = boto3.client("secretsmanager", config=Config(connect_timeout=2, read_timeout=3,
                                                                    retries={"max_attempts": 2, "mode": "standard"}))
        return holder[0].get_secret_value(SecretId=secret_id)["SecretString"]
    return CachedSecret(fetch, ttl_seconds=ttl_seconds, unauthorized_refresh_seconds=unauthorized_refresh_seconds)


@dataclass(frozen=True)
class LicenceSubject:
    """What your IAM resolved: the licence and the trusted expectation from YOUR records."""
    licence_key: str
    expect: VerifyExpectation


_CACHE_HEADERS = {"cache-control", "cdn-cache-control", "cloudflare-cdn-cache-control", "surrogate-control", "expires"}


def _private(response: object) -> LambdaResponse:
    """Licence-gated responses are never cacheable by shared caches, whatever shape the handler returned."""
    if not isinstance(response, dict) or "statusCode" not in response:
        # Payload format 2.0 inference: a non-response value becomes the 200 body.
        is_text = isinstance(response, str)
        response = {"statusCode": 200, "body": response if is_text else json.dumps(response),
                    "headers": {"Content-Type": "text/plain" if is_text else "application/json"}}
    out = dict(response)
    headers = {k: v for k, v in (out.get("headers") or {}).items() if str(k).lower() not in _CACHE_HEADERS}
    out["headers"] = {**headers, "Cache-Control": "private, no-store"}
    if "multiValueHeaders" in out:
        multi = {k: v for k, v in (out["multiValueHeaders"] or {}).items() if str(k).lower() not in _CACHE_HEADERS}
        out["multiValueHeaders"] = {**multi, "Cache-Control": ["private, no-store"]}
    return out


def _response(status: int, body: object, headers: Mapping[str, str] | None = None) -> LambdaResponse:
    return {"statusCode": status, "headers": {**_PRIVATE, **(headers or {})}, "body": json.dumps(body)}


Handler = Callable[[LambdaEvent, Any, VerifiedLicence], LambdaResponse]


def protect(*, client: LicenChainClient | Callable[[], LicenChainClient],
            resolve: Callable[[LambdaEvent], LicenceSubject | None],
            authorize: Callable[[VerifiedLicence, LambdaEvent], bool] | None = None,
            ) -> Callable[[Handler], Callable[[LambdaEvent, Any], LambdaResponse]]:
    """Decorator for a Lambda handler ``(event, context, licence)``. The handler runs only when the licence is
    ``allowed`` AND your ``authorize`` policy (seats, roles, tool permissions) returns True. Denial answers 403,
    unavailability or any resolver/configuration error 503, a missing subject 401. Responses are ``private, no-store``."""
    if not callable(resolve) or (authorize is not None and not callable(authorize)):
        raise LicenChainConfigError("resolve(event) (and authorize, when given) must be callable")

    def decorate(handler: Handler) -> Callable[[LambdaEvent, Any], LambdaResponse]:
        def wrapped(event: LambdaEvent, context: Any) -> LambdaResponse:
            try:
                subject = resolve(event)
                if subject is None:
                    return _response(401, {"error": "unauthenticated"}, {"WWW-Authenticate": "Bearer"})
                active = client() if callable(client) else client
                result: VerifyResult = active.verify_licence(subject.licence_key, subject.expect)
                if result.outcome == "denied":
                    return _response(403, {"error": "licence_denied", "reason": result.reason})
                if result.outcome != "allowed" or result.licence is None:
                    retry = {"Retry-After": str(result.retry_after_seconds)} if result.retry_after_seconds else None
                    return _response(503, {"error": "licence_check_unavailable"}, retry)
                if authorize is not None and authorize(result.licence, event) is not True:
                    return _response(403, {"error": "not_authorized"})
            except Exception:  # noqa: BLE001 - IAM down, bad record or config: never access, never details
                return _response(503, {"error": "licence_check_unavailable"})
            return _private(handler(event, context, result.licence))
        return wrapped
    return decorate


def _raw_body(event: LambdaEvent) -> bytes | None:
    body = event.get("body")
    if body is None:
        return b""
    if not isinstance(body, str):
        return None
    if event.get("isBase64Encoded"):
        if len(body) > (MAX_WEBHOOK_BYTES * 4) // 3 + 8:
            return b"\0" * (MAX_WEBHOOK_BYTES + 1)  # oversize, without decoding it
        try:
            return base64.b64decode(body, validate=True)
        except ValueError:
            return None
    return body.encode("utf-8", "surrogatepass")


def to_lambda_response(response: WebhookResponse) -> LambdaResponse:
    return {"statusCode": response.status, "headers": dict(response.headers), "body": response.body.decode("utf-8")}


def licence_issued_lambda(handler: LicenceIssuedHandler) -> Callable[[LambdaEvent, Any], LambdaResponse]:
    """Lambda handler for signed ``licence.issued`` webhooks using the SDK's durable-accept handler (sync ``accept``).
    API Gateway v2 / Function URLs pass the exact body (base64 when binary), which the signature covers."""
    if not isinstance(handler, LicenceIssuedHandler):
        raise LicenChainConfigError("handler must be a LicenceIssuedHandler")

    def wrapped(event: LambdaEvent, context: Any) -> LambdaResponse:
        http = (event.get("requestContext") or {}).get("http") or {}
        method = http.get("method") or event.get("httpMethod") or "GET"
        return to_lambda_response(handler.handle(str(method), _raw_body(event), event.get("headers") or {}))
    return wrapped
