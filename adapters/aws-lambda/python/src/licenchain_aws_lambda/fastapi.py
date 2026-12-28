"""FastAPI reference integration (``pip install "licenchain-aws-lambda[fastapi]"``), e.g. behind Mangum on Lambda.

Usage::

    app.add_middleware(LicencePrivacyMiddleware)
    guard = licence_dependency(client=..., resolve=..., authorize=...)
    api = APIRouter(dependencies=[Depends(guard)])   # nested routers inherit the guard

``licence_dependency`` decides access (IAM subject, ``allowed`` licence, your policy) and marks the request;
``LicencePrivacyMiddleware`` then makes every response to it ``private, no-store`` with CDN cache headers removed,
whatever produced it. Without the middleware the dependency answers 503. ``licence_issued_endpoint`` receives signed
``licence.issued`` webhooks.
Tested with FastAPI 0.141 / Starlette 1.7.
"""
from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Union

import anyio
from fastapi import HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from licenchain import MAX_WEBHOOK_BYTES, LicenceIssuedHandler, LicenChainClient, LicenChainConfigError, VerifiedLicence

from . import LicenceSubject

Resolve = Callable[[Request], Union[LicenceSubject, None, Awaitable[Union[LicenceSubject, None]]]]
Authorize = Callable[[VerifiedLicence, Request], Union[bool, Awaitable[bool]]]
_PRIVATE = {"Cache-Control": "private, no-store"}
_CACHE_HEADERS = ("cache-control", "cdn-cache-control", "cloudflare-cdn-cache-control", "surrogate-control", "expires")


async def _call(fn, *args):
    """Async callables are awaited; sync ones run in a worker thread so a blocking IAM lookup never stalls the loop."""
    if inspect.iscoroutinefunction(fn):
        return await fn(*args)
    value = await run_in_threadpool(fn, *args)
    return await value if inspect.isawaitable(value) else value


_MARK = "licenchain.private"
_INSTALLED = "licenchain.privacy_middleware"


class LicencePrivacyMiddleware:
    """ASGI middleware that makes every response to a licence-gated request ``private, no-store`` (cache headers
    stripped), whatever produced it: the route, a nested router, ``HTTPException`` or an exception handler.
    ``licence_dependency`` refuses to grant access (503) when this middleware is not installed."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        scope[_INSTALLED] = True

        async def private_send(message) -> None:
            if message.get("type") == "http.response.start" and scope.get(_MARK):
                headers = [(k, v) for k, v in message.get("headers", []) if k.decode("latin-1").lower() not in _CACHE_HEADERS]
                message = {**message, "headers": [*headers, (b"cache-control", b"private, no-store")]}
            await send(message)

        await self.app(scope, receive, private_send)


def licence_dependency(*, client: LicenChainClient, resolve: Resolve, authorize: Authorize | None = None,
                       max_concurrent_checks: int = 10) -> Callable[[Request, Response], Awaitable[VerifiedLicence]]:
    """``Depends(...)`` that returns the verified licence or raises: 401 without an IAM subject, 403 on denial or
    policy refusal, 503 on unavailability or any resolver/configuration error. Never grants access on error.
    Requires :class:`LicencePrivacyMiddleware`, which enforces ``private, no-store`` on every response. Verification
    runs on its own bounded worker pool (``max_concurrent_checks``), so a slow LicenChain cannot starve the app."""
    if not isinstance(client, LicenChainClient) or not callable(resolve) or (authorize is not None and not callable(authorize)):
        raise LicenChainConfigError("licence_dependency needs a LicenChainClient, resolve(request) and optional authorize")
    if type(max_concurrent_checks) is not int or not 1 <= max_concurrent_checks <= 200:
        raise LicenChainConfigError("max_concurrent_checks must be an int within [1, 200]")
    limiter = anyio.CapacityLimiter(max_concurrent_checks)

    async def dependency(request: Request, response: Response) -> VerifiedLicence:
        request.scope[_MARK] = True  # before any decision: 401/403/503 and the content are all private
        if not request.scope.get(_INSTALLED):
            raise HTTPException(503, {"error": "licence_check_unavailable"}, _PRIVATE)  # misconfigured: fail closed
        try:
            subject = await _call(resolve, request)
            if subject is None:
                raise HTTPException(401, {"error": "unauthenticated"}, {**_PRIVATE, "WWW-Authenticate": "Bearer"})
            # The SDK client is synchronous (standard library): keep the event loop and FastAPI's own pool free.
            result = await anyio.to_thread.run_sync(client.verify_licence, subject.licence_key, subject.expect, limiter=limiter)
            if result.outcome == "denied":
                raise HTTPException(403, {"error": "licence_denied", "reason": result.reason}, _PRIVATE)
            if result.outcome != "allowed" or result.licence is None:
                retry = {"Retry-After": str(result.retry_after_seconds)} if result.retry_after_seconds else {}
                raise HTTPException(503, {"error": "licence_check_unavailable"}, {**_PRIVATE, **retry})
            if authorize is not None and await _call(authorize, result.licence, request) is not True:
                raise HTTPException(403, {"error": "not_authorized"}, _PRIVATE)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - IAM down, bad record or config: never access, never details
            raise HTTPException(503, {"error": "licence_check_unavailable"}, _PRIVATE) from None
        response.headers["Cache-Control"] = "private, no-store"
        return result.licence

    return dependency


async def _read_bounded(request: Request) -> bytes | None:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_WEBHOOK_BYTES:
        return None
    chunks, total = [], 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_WEBHOOK_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def licence_issued_endpoint(handler: LicenceIssuedHandler, *, blocking_accept: bool = False) -> Callable[[Request], Awaitable[Response]]:
    """An endpoint for ``app.post(path)(...)`` / ``app.add_api_route``: reads the exact raw body (bounded), verifies and
    acknowledges only after your durable ``accept`` decides. Use an async ``accept``, or pass ``blocking_accept=True``
    for a synchronous one (e.g. psycopg2, boto3) so it runs in a worker thread instead of on the event loop."""
    if not isinstance(handler, LicenceIssuedHandler):
        raise LicenChainConfigError("handler must be a LicenceIssuedHandler")
    if blocking_accept and inspect.iscoroutinefunction(getattr(handler, "_accept", None)):
        raise LicenChainConfigError("blocking_accept=True needs a synchronous accept; an async accept is never acknowledged")

    async def run(method: str, raw: bytes | None, headers):
        if blocking_accept:
            return await run_in_threadpool(handler.handle, method, raw, dict(headers.items()))
        return await handler.handle_async(method, raw, headers)

    async def endpoint(request: Request) -> Response:
        try:
            raw = await _read_bounded(request)
        except Exception:  # noqa: BLE001 - client disconnect or a consumed stream: retried by LicenChain
            result = await run(request.method, None, request.headers)
            return Response(result.body, result.status, dict(result.headers))
        if raw is None:
            return Response(b'{"error":"payload_too_large"}', 413, {"Content-Type": "application/json", **_PRIVATE})
        result = await run(request.method, raw, request.headers)
        return Response(result.body, result.status, dict(result.headers))

    return endpoint
