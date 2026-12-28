"""Python licence.issued handler: durable accept before ACK, duplicates, conflicts and retryable failures."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from types import SimpleNamespace

import pytest
from test_webhook import DEFAULTS, EXPECT, NOW

from licenchain import (
    MAX_ACK_BYTES, LicenceIssuedDecision, LicenceIssuedHandler, LicenChainConfigError, StoredDelivery, classify_delivery,
)


def signed(body: dict | None = None, secret: str | None = None, extra: bytes = b"") -> tuple[bytes, dict]:
    body = body or DEFAULTS["event"]
    raw = json.dumps(body, separators=(",", ":")).encode() + extra
    ts = str(DEFAULTS["timestamp"])
    sig = hmac.new((secret or DEFAULTS["secret"]).encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    return raw, {"LC-Timestamp": ts, "LC-Signature": f"v1={sig}", "LC-Event-Id": body["eventId"]}


class Store:
    """A durable-store stand-in for tests only: real applications commit (UNIQUE eventId) before deciding."""

    def __init__(self) -> None:
        self.rows: dict[str, StoredDelivery] = {}

    def accept(self, event) -> LicenceIssuedDecision:
        kind = classify_delivery(self.rows.get(event.event_id), event)
        if kind == "event_conflict":
            return LicenceIssuedDecision("conflict", "event_conflict")
        if kind == "duplicate":
            return LicenceIssuedDecision("duplicate")
        self.rows[event.event_id] = StoredDelivery(event.event_id, event.payload_digest)
        return LicenceIssuedDecision("accepted")


def handler(accept, on_error=None) -> LicenceIssuedHandler:
    return LicenceIssuedHandler(secrets=DEFAULTS["secret"], expect=EXPECT, accept=accept, now=lambda: NOW,
                                on_error=on_error)


def body(response) -> dict:
    assert len(response.body) <= MAX_ACK_BYTES
    return json.loads(response.body)


def test_first_delivery_duplicate_and_conflict() -> None:
    store = Store()
    h = handler(store.accept)
    first = h.handle("POST", *signed())
    assert first.status == 200 and first.headers["Cache-Control"] == "no-store"
    assert body(first) == {"received": True, "duplicate": False, "eventId": DEFAULTS["event"]["eventId"],
                           "orderId": DEFAULTS["event"]["externalOrderId"],
                           "licenceKey": DEFAULTS["event"]["data"]["licenceKey"]}
    assert body(h.handle("POST", *signed()))["duplicate"] is True
    changed = {**DEFAULTS["event"], "occurredAt": "2027-03-02T08:59:59.000Z"}
    conflict = h.handle("POST", *signed(changed))
    assert (conflict.status, body(conflict)) == (409, {"error": "event_conflict"})
    assert len(store.rows) == 1


def test_rejections_never_reach_accept() -> None:
    calls: list = []
    h = handler(lambda e: calls.append(e) or LicenceIssuedDecision("accepted"))
    assert h.handle("POST", *signed(secret="whsec_synthetic_attacker_secret_0001")).status == 401
    assert h.handle("GET", *signed()).status == 405
    raw, headers = signed(extra=b" " * (17 * 1024))
    assert (h.handle("POST", raw, headers).status, body(h.handle("POST", raw, headers))) == (413, {"error": "payload_too_large"})
    assert h.handle("POST", None, signed()[1]).status == 503, "an unavailable body is retried, not lost"
    assert calls == []


def test_failing_or_undecided_accept_is_never_acknowledged() -> None:
    codes: list = []

    def broken(event):
        raise RuntimeError("db down: postgres://user:secret@host")

    failing = handler(broken, codes.append).handle("POST", *signed())
    assert (failing.status, body(failing)) == (503, {"error": "temporarily_unavailable", "retryable": True})
    assert b"secret@host" not in failing.body and codes == ["accept_failed"]
    later = handler(lambda e: LicenceIssuedDecision("retry_later", retry_after_seconds=120)).handle("POST", *signed())
    assert (later.status, later.headers.get("Retry-After")) == (503, "120")
    assert handler(lambda e: "accepted").handle("POST", *signed()).status == 503
    licence = handler(lambda e: LicenceIssuedDecision("conflict", "licence_conflict")).handle("POST", *signed())
    assert (licence.status, body(licence)) == (409, {"error": "licence_conflict"})


def test_async_accept() -> None:
    store = Store()

    async def accept(event):
        await asyncio.sleep(0)
        return store.accept(event)

    h = handler(accept)
    assert asyncio.run(h.handle_async("POST", *signed())).status == 200
    reported: list = []

    async def on_error(code):
        reported.append(code)

    async def broken(event):
        raise RuntimeError("db down")

    assert asyncio.run(handler(broken, on_error).handle_async("POST", *signed())).status == 503
    assert handler(lambda e: 1 / 0, on_error).handle("POST", *signed()).status == 503
    assert reported == ["accept_failed"], "awaited in async handling, closed (not leaked) in sync handling"
    assert h.handle("POST", *signed()).status == 503, "an async hook cannot be used synchronously"
    assert len(store.rows) == 1


def test_misuse_fails_closed() -> None:
    with pytest.raises(LicenChainConfigError):
        LicenceIssuedHandler(secrets=DEFAULTS["secret"], expect=EXPECT, accept=None)  # type: ignore[arg-type]
    with pytest.raises(LicenChainConfigError):
        LicenceIssuedHandler(secrets="short", expect=EXPECT, accept=lambda e: LicenceIssuedDecision("accepted"))
    for bad in ({"now": lambda: NOW.replace(tzinfo=None)}, {"now": NOW}, {"on_error": "log"}):
        with pytest.raises(LicenChainConfigError):
            LicenceIssuedHandler(secrets=DEFAULTS["secret"], expect=EXPECT, accept=lambda e: None, **bad)
    h = handler(lambda e: LicenceIssuedDecision("accepted"))
    assert DEFAULTS["secret"] not in repr(h)
    event = SimpleNamespace(event_id="evt_lc_licence_issued_x", payload_digest="x")
    with pytest.raises(LicenChainConfigError):
        classify_delivery(StoredDelivery("other", "x"), event)  # type: ignore[arg-type]
