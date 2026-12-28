"""Acknowledgement helpers and a framework-neutral handler for ``licence.issued`` (same semantics as the TS SDK).

Adapters (FastAPI, AWS Lambda) turn :class:`WebhookResponse` into their own response type.
"""
from __future__ import annotations

import inspect
import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal, Union

from ._http import LicenChainConfigError
from .webhook import (
    MAX_WEBHOOK_BYTES, LicenceIssuedEvent, LicenceIssuedExpectation, check_options, verify_licence_issued_webhook,
)

MAX_ACK_BYTES = 4096


@dataclass(frozen=True)
class WebhookResponse:
    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=lambda: {"Content-Type": "application/json",
                                                                "Cache-Control": "no-store"})


@dataclass(frozen=True)
class LicenceIssuedDecision:
    """What your application did with a verified event. Decide only AFTER the event is durably stored."""
    result: Literal["accepted", "duplicate", "conflict", "retry_later"]
    code: Literal["event_conflict", "licence_conflict"] | None = None
    retry_after_seconds: int | None = None


@dataclass(frozen=True)
class StoredDelivery:
    event_id: str
    payload_digest: str


AcceptHook = Callable[[LicenceIssuedEvent], Union[LicenceIssuedDecision, Awaitable[LicenceIssuedDecision]]]


def classify_delivery(stored: StoredDelivery | None, event: LicenceIssuedEvent) -> Literal["new", "duplicate", "event_conflict"]:
    """Same eventId and digest: ``duplicate`` (acknowledge again); another digest: ``event_conflict`` (permanent 409).
    Store with a UNIQUE constraint on eventId; when an insert collides, classify again against the winning row."""
    if stored is None:
        return "new"
    if stored.event_id != event.event_id:
        raise LicenChainConfigError("stored delivery belongs to another eventId")
    return "duplicate" if stored.payload_digest == event.payload_digest else "event_conflict"


def _json(status: int, body: dict, headers: Mapping[str, str] | None = None) -> WebhookResponse:
    return WebhookResponse(status, json.dumps(body, separators=(",", ":")).encode("utf-8"),
                           {"Content-Type": "application/json", "Cache-Control": "no-store", **(headers or {})})


def licence_issued_ack(event: LicenceIssuedEvent, duplicate: bool) -> WebhookResponse:
    """Exactly what LicenChain checks: 200 with received, duplicate, eventId, orderId (= externalOrderId), licenceKey."""
    return _json(200, {"received": True, "duplicate": bool(duplicate), "eventId": event.event_id,
                       "orderId": event.external_order_id, "licenceKey": event.licence_key})


def webhook_error(status: int, error: str, **extra: object) -> WebhookResponse:
    """A rejection (400/409/413/422 are permanent; 401 and 503 are retried). Never echoes the payload."""
    return _json(status, {"error": error, **extra})


def webhook_conflict(code: Literal["event_conflict", "licence_conflict"]) -> WebhookResponse:
    return webhook_error(409, code)


def webhook_retry_later(retry_after_seconds: int | None = None) -> WebhookResponse:
    """Temporary failure in YOUR system: LicenChain retries with backoff."""
    valid = type(retry_after_seconds) is int and retry_after_seconds > 0
    headers = {"Retry-After": str(min(retry_after_seconds, 3600))} if valid else None  # type: ignore[type-var]
    return _json(503, {"error": "temporarily_unavailable", "retryable": True}, headers)


def _respond(event: LicenceIssuedEvent, decision: object) -> WebhookResponse:
    if not isinstance(decision, LicenceIssuedDecision):
        return webhook_retry_later()  # an unknown decision is never acknowledged
    if decision.result in ("accepted", "duplicate"):
        return licence_issued_ack(event, decision.result == "duplicate")
    if decision.result == "conflict":
        return webhook_conflict("licence_conflict" if decision.code == "licence_conflict" else "event_conflict")
    return webhook_retry_later(decision.retry_after_seconds)


class LicenceIssuedHandler:
    """Verify, wait for your durable ``accept`` decision, and only then acknowledge.

    ``accept`` may be sync or async; raising answers 503 so LicenChain retries. ``on_error`` only ever receives the
    code ``accept_failed``. Configuration is validated at construction."""

    def __init__(self, *, secrets: str | Sequence[str], expect: LicenceIssuedExpectation, accept: AcceptHook,
                 now: Callable[[], datetime] | None = None, on_error: Callable[[str], None] | None = None) -> None:
        if not callable(accept):
            raise LicenChainConfigError("accept(event) must durably store the event")
        if on_error is not None and not callable(on_error):
            raise LicenChainConfigError("on_error must be callable")
        if now is not None and not callable(now):
            raise LicenChainConfigError("now must be a callable returning a timezone-aware datetime")
        check_options(secrets, {}, expect, now() if now is not None else None)  # fails at start-up, not per delivery
        self._secrets, self._expect, self._accept, self._now, self._on_error = secrets, expect, accept, now, on_error

    def __repr__(self) -> str:  # never show secrets
        return f"LicenceIssuedHandler(environment={self._expect.environment!r})"

    def _verify(self, method: str, raw_body: bytes | None, headers: Mapping[str, str]):
        if method.upper() != "POST":
            return _json(405, {"error": "method_not_allowed"}, {"Allow": "POST"})
        if raw_body is None:  # body unavailable (already consumed, stream error): our fault, retried
            return webhook_retry_later()
        if len(raw_body) > MAX_WEBHOOK_BYTES:
            return webhook_error(413, "payload_too_large")
        result = verify_licence_issued_webhook(raw_body, headers, secrets=self._secrets, expect=self._expect,
                                               now=self._now() if self._now else None)
        return result.event if result.ok else webhook_error(result.status or 400, result.error or "invalid_payload")

    def _report(self) -> object:
        try:
            return self._on_error("accept_failed") if self._on_error is not None else None
        except Exception:  # noqa: BLE001 - never changes the response
            return None

    def _failed(self) -> WebhookResponse:
        outcome = self._report()
        if inspect.iscoroutine(outcome):
            outcome.close()  # an async hook cannot run in synchronous handling
        return webhook_retry_later()

    async def _failed_async(self) -> WebhookResponse:
        outcome = self._report()
        if inspect.isawaitable(outcome):
            try:
                await outcome
            except Exception:  # noqa: BLE001 - never changes the response
                pass
        return webhook_retry_later()

    def handle(self, method: str, raw_body: bytes | None, headers: Mapping[str, str]) -> WebhookResponse:
        """Synchronous handling; ``accept`` must be synchronous."""
        event = self._verify(method, raw_body, headers)
        if isinstance(event, WebhookResponse):
            return event
        try:
            decision = self._accept(event)
            if inspect.isawaitable(decision):
                if inspect.iscoroutine(decision):
                    decision.close()
                raise LicenChainConfigError("accept is async: use handle_async")
        except Exception:  # noqa: BLE001 - never acknowledged; LicenChain retries
            return self._failed()
        return _respond(event, decision)

    async def handle_async(self, method: str, raw_body: bytes | None, headers: Mapping[str, str]) -> WebhookResponse:
        """Asynchronous handling (FastAPI/ASGI); ``accept`` may be sync or async."""
        event = self._verify(method, raw_body, headers)
        if isinstance(event, WebhookResponse):
            return event
        try:
            decision = self._accept(event)
            if inspect.isawaitable(decision):
                decision = await decision
        except Exception:  # noqa: BLE001 - never acknowledged; LicenChain retries
            return await self._failed_async()
        return _respond(event, decision)
