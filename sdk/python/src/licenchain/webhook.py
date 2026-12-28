"""Verification of signed ``licence.issued`` v1.0 webhooks, same rules and shared vectors as the TS SDK.

``ok`` proves LicenChain signed this body recently; it does NOT mean first delivery. Deduplicate on ``event_id`` and
``payload_digest`` in durable storage before any side effect, then acknowledge with exactly 200 and
``{received, duplicate, eventId, orderId, licenceKey}`` (helpers follow in ``webhook_handler``).
"""
from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from ._http import LicenChainConfigError, parse_json
from ._licence_key import parse_licence_key
from .verify import parse_timestamp

LICENCE_ISSUED_EVENT_TYPE = "licence.issued"
LICENCE_ISSUED_EVENT_ID_PREFIX = "evt_lc_licence_issued_"
WEBHOOK_TOLERANCE_SECONDS = 300
MAX_WEBHOOK_BYTES = 16 * 1024
_A = re.ASCII
_OBJECT_ID = re.compile(r"[a-f0-9]{24}", _A | re.IGNORECASE)
_ORDER_ID = re.compile(r"(?:(?:b2b|stripe):[A-Za-z0-9._-]{3,255}|[A-Za-z0-9._:/-]{1,100})", _A)
_ASSET_ID = re.compile(r"[A-Za-z0-9._:-]{1,255}", _A)
_REQUEST_ID = re.compile(r"lreq_[A-Za-z0-9]{1,64}", _A)
_CONTRACT = re.compile(r"0x[0-9a-f]{40}", _A)
_TOKEN_ID = re.compile(r"(0|[1-9][0-9]{0,77})", _A)
_TX_HASH = re.compile(r"0x[0-9a-f]{64}", _A)
_ORGANIZATION = re.compile(r"org_[a-f0-9]{24}", _A)
_SIGNATURE = re.compile(r"[0-9a-f]{64}", _A)
_TIMESTAMP = re.compile(r"[0-9]{1,12}", _A)
# JavaScript String.prototype.trim() removes exactly these (WhiteSpace and LineTerminator).
_JS_TRIM = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a" \
           "\u2028\u2029\u202f\u205f\u3000\ufeff"
_TERMS = ("productRef", "termsVersion", "validFrom", "validUntil", "statusAtIssuance", "buyerOrganizationId",
          "licenceHolderId")


@dataclass(frozen=True)
class LicenceIssuedExpectation:
    """What your own configuration says this endpoint receives. Never derived from the event itself."""
    environment: Literal["sandbox", "production"]
    marketplace_id: str


@dataclass(frozen=True)
class IssuedTerms:
    product_ref: str | None
    terms_version: str | None
    valid_from: datetime | None
    valid_until: datetime | None
    status_at_issuance: Literal["active", "not_yet_valid"]
    buyer_organization_id: str | None
    licence_holder_id: str | None


@dataclass(frozen=True)
class LicenceIssuedEvent:
    event_id: str
    occurred_at: datetime
    environment: str
    marketplace_id: str
    external_order_id: str
    request_id: str | None
    terms: IssuedTerms | None
    transaction_id: str
    asset_id: str
    licence_key: str
    chain_id: int
    contract_address: str
    token_id: str
    mint_transaction_hash: str
    payload_digest: str  # SHA-256 hex of the raw body: same eventId with another digest is a conflict


@dataclass(frozen=True)
class LicenceIssuedVerification:
    """``status`` is what to answer with on rejection: 401 is retried by LicenChain; 400/413/422 are permanent."""
    ok: bool
    event: LicenceIssuedEvent | None = None
    status: int | None = None
    error: str | None = None


@dataclass(frozen=True)
class WebhookSignatureVerification:
    """``ok`` only authenticates the bytes (LicenChain signed them recently); it asserts nothing about their content."""
    ok: bool
    status: int | None = None
    error: str | None = None


def _bad(status: int, error: str) -> LicenceIssuedVerification:
    return LicenceIssuedVerification(False, status=status, error=error)


def _header(headers: Mapping[str, str], name: str) -> str | None:
    """Like ``Headers.get``: case-insensitive, repeated headers joined with ``", "``."""
    values = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == name.lower() and isinstance(v, str)]
    return ", ".join(values) if values else None


def _safe_int(value: object) -> int | None:
    if isinstance(value, float) and value.is_integer():
        value = int(value)  # JSON 1.0 is the number 1, as in JavaScript
    return value if type(value) is int and 1 <= value <= 2**53 - 1 else None


def _check_signature_options(secrets: str | Sequence[str], headers: object, now: object) -> list[str]:
    keys = [secrets] if isinstance(secrets, str) else list(secrets) if isinstance(secrets, (list, tuple)) else []
    if not 1 <= len(keys) <= 4 or any(not isinstance(s, str) or len(s) < 16 for s in keys):
        raise LicenChainConfigError("secrets must be 1-4 webhook signing secrets of at least 16 characters")
    if not callable(getattr(headers, "items", None)):  # dict, Starlette, Django and Werkzeug headers
        raise LicenChainConfigError("headers must be the received request headers")
    if now is not None and (not isinstance(now, datetime) or now.utcoffset() is None):
        raise LicenChainConfigError("now must be a timezone-aware datetime")
    return keys


def check_options(secrets: str | Sequence[str], headers: object, expect: object, now: object) -> list[str]:
    """Validates configuration; raises LicenChainConfigError. Shared with the handler for start-up checks."""
    keys = _check_signature_options(secrets, headers, now)
    if not isinstance(expect, LicenceIssuedExpectation) or expect.environment not in ("sandbox", "production") \
            or not isinstance(expect.marketplace_id, str) or not _OBJECT_ID.fullmatch(expect.marketplace_id):
        raise LicenChainConfigError("expect needs environment (sandbox|production) and your 24-hex marketplace_id")
    return keys


def _raw_bytes(raw_body: object) -> bytes:
    if not isinstance(raw_body, (bytes, bytearray, str)):
        raise LicenChainConfigError("raw_body must be the received bytes or text")
    if isinstance(raw_body, str):  # encode like TextEncoder: lone surrogates become U+FFFD instead of raising
        return raw_body.encode("utf-16", "surrogatepass").decode("utf-16", "replace").encode("utf-8")
    return bytes(raw_body)  # private copy


def _authenticate(raw: bytes, headers: Mapping[str, str], keys: list[str], now: datetime | None) -> WebhookSignatureVerification:
    def bad(status: int, error: str) -> WebhookSignatureVerification:
        return WebhookSignatureVerification(False, status=status, error=error)

    if len(raw) > MAX_WEBHOOK_BYTES:
        return bad(413, "payload_too_large")
    timestamp, signature = _header(headers, "LC-Timestamp"), _header(headers, "LC-Signature")
    if not timestamp or not signature:
        return bad(401, "missing_signature")
    candidates = [s.strip(_JS_TRIM)[3:] for s in signature.split(",") if s.strip(_JS_TRIM).startswith("v1=")]
    if not _TIMESTAMP.fullmatch(timestamp) or not 1 <= len(candidates) <= 4 \
            or any(not _SIGNATURE.fullmatch(c) for c in candidates):
        return bad(401, "malformed_signature")
    current = now or datetime.now(timezone.utc)
    current = current.replace(microsecond=current.microsecond // 1000 * 1000)  # millisecond clock, like Date
    if abs(current.timestamp() - int(timestamp)) > WEBHOOK_TOLERANCE_SECONDS:
        return bad(401, "timestamp_out_of_tolerance")
    matched = False
    for secret in keys:
        expected = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + raw, hashlib.sha256).hexdigest()
        for candidate in candidates:
            matched = hmac.compare_digest(candidate, expected) or matched
    return WebhookSignatureVerification(True) if matched else bad(401, "invalid_signature")


def verify_webhook_signature(raw_body: bytes | str, headers: Mapping[str, str], *, secrets: str | Sequence[str],
                             now: datetime | None = None) -> WebhookSignatureVerification:
    """Authenticates a LicenChain-signed delivery (size, ``LC-Timestamp`` freshness, ``LC-Signature`` HMAC over the raw
    body) WITHOUT interpreting it: for other event types LicenChain signs with the same secret and scheme on the same
    endpoint. Never licence issuance evidence; for ``licence.issued`` use :func:`verify_licence_issued_webhook`, which
    applies exactly these checks first. Never raises for bad input."""
    keys = _check_signature_options(secrets, headers, now)
    return _authenticate(_raw_bytes(raw_body), headers, keys, now)


def verify_licence_issued_webhook(raw_body: bytes | str, headers: Mapping[str, str], *, secrets: str | Sequence[str],
                                  expect: LicenceIssuedExpectation, now: datetime | None = None,
                                  ) -> LicenceIssuedVerification:
    """Verifies signature, freshness, schema, licence identity and your expectations. Never raises for bad input."""
    keys = check_options(secrets, headers, expect, now)
    raw = _raw_bytes(raw_body)
    signed = _authenticate(raw, headers, keys, now)
    if not signed.ok:
        return _bad(signed.status, signed.error)  # type: ignore[arg-type]

    try:
        text = raw.decode("utf-8-sig")  # strict, and a leading BOM is dropped like TextDecoder
    except UnicodeDecodeError:
        return _bad(400, "invalid_payload")
    body = parse_json(text)
    if not isinstance(body, dict):
        return _bad(400, "invalid_payload")
    event_id = body.get("eventId")
    if isinstance(event_id, str) and event_id.startswith("evt_sw_"):
        return _bad(422, "incomplete_evidence")
    if body.get("schemaVersion") != "1.0":
        return _bad(422, "unsupported_schema_version")
    if body.get("type") != LICENCE_ISSUED_EVENT_TYPE:
        return _bad(422, "unsupported_event_type")
    d = body.get("data")
    if not isinstance(d, dict):
        return _bad(400, "invalid_data")
    tx = d.get("transactionId")
    if not isinstance(tx, str) or not _OBJECT_ID.fullmatch(tx):
        return _bad(400, "invalid_transaction_id")
    if event_id != LICENCE_ISSUED_EVENT_ID_PREFIX + tx:
        return _bad(422, "event_transaction_mismatch")
    event_id_header = _header(headers, "LC-Event-Id")
    if event_id_header is None:
        return _bad(400, "missing_event_id")
    if event_id_header != event_id:
        return _bad(422, "event_id_mismatch")
    occurred_at = parse_timestamp(body.get("occurredAt"))
    checks = (
        (occurred_at is not None, "invalid_occurred_at"),
        (body.get("environment") in ("sandbox", "production"), "invalid_environment"),
        (isinstance(body.get("marketplaceId"), str) and _OBJECT_ID.fullmatch(body["marketplaceId"]), "invalid_marketplace_id"),
        (isinstance(body.get("externalOrderId"), str) and _ORDER_ID.fullmatch(body["externalOrderId"]), "invalid_external_order_id"),
        ("requestId" not in body or (isinstance(body["requestId"], str) and _REQUEST_ID.fullmatch(body["requestId"])), "invalid_request_id"),
        (isinstance(d.get("assetId"), str) and _ASSET_ID.fullmatch(d["assetId"]), "invalid_asset_id"),
        (_safe_int(d.get("chainId")) is not None, "invalid_chain_id"),
        (isinstance(d.get("contractAddress"), str) and _CONTRACT.fullmatch(d["contractAddress"]), "invalid_contract_address"),
        (isinstance(d.get("tokenId"), str) and _TOKEN_ID.fullmatch(d["tokenId"]), "invalid_token_id"),
    )
    for passed, error in checks:
        if not passed:
            return _bad(400, error)
    if not isinstance(d.get("mintTransactionHash"), str) or not _TX_HASH.fullmatch(d["mintTransactionHash"]):
        return _bad(422, "incomplete_evidence")
    chain_id = _safe_int(d["chainId"])
    key = parse_licence_key(d.get("licenceKey"))
    if key is None or key.key != d.get("licenceKey") or d["licenceKey"] != f"{chain_id}:{d['contractAddress']}:{d['tokenId']}":
        return _bad(422, "licence_key_mismatch")

    present = [k for k in _TERMS if k in d]
    if ("requestId" in body) != bool(present) or 0 < len(present) < len(_TERMS):
        return _bad(422, "incomplete_evidence")
    terms = None
    if present:
        valid_from, valid_until = (None if d[k] is None else parse_timestamp(d[k]) for k in ("validFrom", "validUntil"))
        nullable = lambda v: v is None or (isinstance(v, str) and v != "")  # noqa: E731
        orgs_ok = all(v is None or (isinstance(v, str) and _ORGANIZATION.fullmatch(v))
                      for v in (d["buyerOrganizationId"], d["licenceHolderId"]))
        expected_status = "not_yet_valid" if valid_from and occurred_at < valid_from else "active"
        if not nullable(d["productRef"]) or not nullable(d["termsVersion"]) \
                or (d["validFrom"] is not None and valid_from is None) or (d["validUntil"] is not None and valid_until is None) \
                or (valid_from and valid_until and valid_until <= valid_from) \
                or (d["productRef"] is not None and d["productRef"] != d["assetId"]) \
                or d["statusAtIssuance"] != expected_status or not orgs_ok:
            return _bad(422, "invalid_terms")
        terms = IssuedTerms(d["productRef"], d["termsVersion"], valid_from, valid_until, d["statusAtIssuance"],
                            d["buyerOrganizationId"], d["licenceHolderId"])
    if body["environment"] != expect.environment:
        return _bad(422, "environment_mismatch")
    if body["marketplaceId"].lower() != expect.marketplace_id.lower():
        return _bad(422, "marketplace_mismatch")
    return LicenceIssuedVerification(True, LicenceIssuedEvent(
        event_id, occurred_at, body["environment"], body["marketplaceId"], body["externalOrderId"], body.get("requestId"),
        terms, tx, d["assetId"], key.key, key.chain_id, key.contract_address, key.token_id, d["mintTransactionHash"],
        hashlib.sha256(raw).hexdigest()))
