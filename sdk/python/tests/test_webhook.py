"""Runs the shared licence.issued webhook vectors through the Python SDK (synthetic secrets, signed at test time)."""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime

import pytest
from test_verify_vectors import load

from licenchain import (
    LicenceIssuedExpectation, LicenChainConfigError, WebhookSignatureVerification, verify_licence_issued_webhook,
    verify_webhook_signature,
)

VECTORS = load("webhook-licence-issued.json")
DEFAULTS = VECTORS["defaults"]
EXPECT = LicenceIssuedExpectation(DEFAULTS["expect"]["environment"], DEFAULTS["expect"]["marketplaceId"])
NOW = datetime.fromisoformat(DEFAULTS["now"].replace("Z", "+00:00"))
# Rejections decided by authentication alone; every other vector is correctly signed and fresh.
SIGNATURE_ERRORS = {"payload_too_large", "missing_signature", "malformed_signature", "timestamp_out_of_tolerance",
                    "invalid_signature"}


def event_body(vector: dict) -> dict:
    if "body" in vector:
        return vector["body"]
    body = {**DEFAULTS["event"], **vector.get("bodyPatch", {})}
    body["data"] = {**DEFAULTS["event"]["data"], **vector.get("dataPatch", {})}
    for key in vector.get("bodyRemove", []):
        body.pop(key, None)
    for key in vector.get("dataRemove", []):
        body["data"].pop(key, None)
    return body


@pytest.mark.parametrize("vector", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_webhook_vector(vector: dict) -> None:
    if "rawHex" in vector:
        raw = bytes.fromhex(vector["rawHex"])
    else:
        raw = (vector["raw"] if "raw" in vector else json.dumps(event_body(vector), separators=(",", ":"))).encode()
    ts = vector.get("timestamp", DEFAULTS["timestamp"])
    timestamp = None if ts is None else str(ts)
    valid = hmac.new(vector.get("signWith", DEFAULTS["secret"]).encode(), f"{timestamp}.".encode() + raw,
                     hashlib.sha256).hexdigest()
    signature = vector.get("signature", "v1={valid}")
    if signature is not None:
        signature = signature.replace("{valid}", valid).replace("{VALID}", valid.upper())
    delivered = raw.replace(b"order-2027-0001", b"order-2027-0002") if vector.get("tamper") else raw
    event_id = vector["eventIdHeader"] if "eventIdHeader" in vector else event_body(vector).get("eventId")
    headers = {k: v for k, v in {"LC-Timestamp": timestamp, "LC-Signature": signature, "LC-Event-Id": event_id}.items()
               if v is not None}
    if vector.get("lowercaseHeaders"):
        headers = {k.lower(): v for k, v in headers.items()}
    secrets = [DEFAULTS["secret"] if s == "{default}" else s for s in vector.get("secrets", [DEFAULTS["secret"]])]
    expected = vector["expected"]
    signed = verify_webhook_signature(delivered, headers, secrets=secrets, now=NOW)
    assert signed == (WebhookSignatureVerification(False, expected["status"], expected["error"])
                      if not expected["ok"] and expected["error"] in SIGNATURE_ERRORS else WebhookSignatureVerification(True))
    result = verify_licence_issued_webhook(delivered, headers, secrets=secrets, expect=EXPECT, now=NOW)
    assert result.ok == expected["ok"], result
    if not result.ok:
        assert (result.status, result.error) == (expected["status"], expected["error"])
        return
    event = result.event
    assert (event.event_id, event.licence_key, event.external_order_id) == (
        DEFAULTS["event"]["eventId"], DEFAULTS["event"]["data"]["licenceKey"], DEFAULTS["event"]["externalOrderId"])
    assert event.request_id == (DEFAULTS["event"]["requestId"] if expected["terms"] else None)
    assert (event.terms is not None) == expected["terms"]
    assert event.payload_digest == hashlib.sha256(delivered).hexdigest()
    assert DEFAULTS["secret"] not in repr(result)


@pytest.mark.parametrize("bad", [
    {"secrets": "short"}, {"secrets": []}, {"secrets": [DEFAULTS["secret"]] * 5},
    {"expect": LicenceIssuedExpectation("staging", DEFAULTS["expect"]["marketplaceId"])},  # type: ignore[arg-type]
    {"expect": {"environment": "sandbox"}}, {"headers": None}, {"now": NOW.replace(tzinfo=None)},
])
def test_webhook_configuration_fails_closed(bad: dict) -> None:
    options = {"secrets": DEFAULTS["secret"], "expect": EXPECT, "now": NOW, **bad}
    headers = options.pop("headers", {})
    with pytest.raises(LicenChainConfigError):
        verify_licence_issued_webhook(b"{}", headers, **options)


@pytest.mark.parametrize("bad", [
    {"secrets": "short"}, {"secrets": []}, {"headers": None}, {"now": NOW.replace(tzinfo=None)}, {"raw_body": {}},
])
def test_signature_configuration_fails_closed(bad: dict) -> None:
    options = {"raw_body": b"{}", "headers": {}, "secrets": DEFAULTS["secret"], "now": NOW, **bad}
    with pytest.raises(LicenChainConfigError):
        verify_webhook_signature(options.pop("raw_body"), options.pop("headers"), **options)


def test_hostile_input_never_raises_and_matches_typescript() -> None:
    raw = json.dumps(DEFAULTS["event"], separators=(",", ":"))
    headers = {"LC-Timestamp": str(DEFAULTS["timestamp"]), "LC-Event-Id": DEFAULTS["event"]["eventId"]}
    sign = lambda body: "v1=" + hmac.new(DEFAULTS["secret"].encode(), f"{DEFAULTS['timestamp']}.".encode() + body,  # noqa: E731
                                         hashlib.sha256).hexdigest()
    lone = verify_licence_issued_webhook('{"a":"\ud800"}', {**headers, "LC-Signature": "v1=" + "0" * 64},
                                         secrets=DEFAULTS["secret"], expect=EXPECT, now=NOW)
    assert (lone.status, lone.error) == (401, "invalid_signature")
    deep = b"[" * 5000 + b"]" * 5000
    nested = verify_licence_issued_webhook(deep, {**headers, "LC-Signature": sign(deep)}, secrets=DEFAULTS["secret"],
                                           expect=EXPECT, now=NOW)
    assert (nested.status, nested.error) == (400, "invalid_payload")

    class WerkzeugLikeHeaders:  # not a Mapping; repeated headers are separate items
        def __init__(self, items):
            self._items = items

        def items(self):
            return list(self._items)

    repeated = WerkzeugLikeHeaders([*headers.items(), ("LC-Signature", "v1=" + "0" * 64),
                                    ("lc-signature", sign(raw.encode()) + "\ufeff")])
    assert verify_licence_issued_webhook(raw, repeated, secrets=DEFAULTS["secret"], expect=EXPECT, now=NOW).ok
