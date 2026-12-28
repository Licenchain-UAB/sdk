"""Fail-closed licence verification (``POST /api/integrations/v1/licenses/verify``), same semantics as the TS SDK."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from ._http import ClientConfig, LicenChainConfigError, parse_json, retry_after_seconds, send
from ._licence_key import parse_licence_key

VERIFY_PATH = "/api/integrations/v1/licenses/verify"
CHECKED_AT_MAX_FUTURE = timedelta(seconds=60)
CHECKED_AT_MAX_AGE = timedelta(seconds=120)
_KNOWN_STATUSES = {"suspended", "revoked", "expired", "not_yet_valid", "unverified"}
_ISO = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:[0-5]\d)", re.ASCII)
_MAX_SAFE_INTEGER = 2**53 - 1


def parse_timestamp(value: object) -> datetime | None:
    """Strict RFC 3339 timestamp with an explicit offset; ``None`` when absent or malformed (impossible dates,
    hour 24, leap seconds and the unknown offset ``-00:00`` are rejected)."""
    match = _ISO.fullmatch(value) if isinstance(value, str) else None
    if match is None or match[3] == "-00:00":
        return None
    millis = (match[2] or "")[:3].ljust(3, "0")  # millisecond precision, like the TS SDK; padded for Python 3.10
    try:
        parsed = datetime.fromisoformat(f"{match[1]}.{millis}000{'+00:00' if match[3] == 'Z' else match[3]}")
    except ValueError:
        return None
    offset = parsed.utcoffset()
    return parsed if offset is not None and abs(offset) <= timedelta(hours=14) else None


@dataclass(frozen=True)
class VerifyExpectation:
    """What the Seller's own trusted records say this licence must be for. Never taken from the end user."""
    marketplace_id: str
    product_ref: str | None = None
    asset_id: str | None = None
    buyer_organization_id: str | None = None
    licence_holder_id: str | None = None

    def __post_init__(self) -> None:
        values = (self.marketplace_id, self.product_ref, self.asset_id, self.buyer_organization_id, self.licence_holder_id)
        if not isinstance(self.marketplace_id, str) or not self.marketplace_id:
            raise LicenChainConfigError("expect.marketplace_id (from your trusted records) is required")
        if self.product_ref is None and self.asset_id is None:
            raise LicenChainConfigError("expect.product_ref or expect.asset_id (from your trusted records) is required")
        if any(v is not None and (not isinstance(v, str) or not v or len(v) > 256) for v in values):
            raise LicenChainConfigError("expectation values must be non-empty strings")


@dataclass(frozen=True)
class VerifiedLicence:
    licence_key: str
    marketplace_id: str
    product_ref: str | None
    asset_id: str | None
    transaction_id: str
    buyer_organization_id: str | None
    licence_holder_id: str | None
    valid_from: datetime | None
    valid_until: datetime | None
    revision: int
    checked_at: datetime
    status: str = "active"


@dataclass(frozen=True)
class VerifyResult:
    """``allowed`` only when every check passed; ``denied`` is a business answer, ``unavailable`` technical. Both deny."""
    outcome: Literal["allowed", "denied", "unavailable"]
    reason: str
    field: str | None = None
    http_status: int | None = None
    retry_after_seconds: int | None = None
    licence: VerifiedLicence | None = None

    @property
    def allowed(self) -> bool:
        return self.outcome == "allowed"


def _deny(reason: str, field: str | None = None) -> VerifyResult:
    return VerifyResult("denied", reason, field=field)


def _unavailable(reason: str, http_status: int | None = None, retry: int | None = None) -> VerifyResult:
    return VerifyResult("unavailable", reason, http_status=http_status, retry_after_seconds=retry)


_string = (lambda v: isinstance(v, str))  # noqa: E731
_nullable_string = (lambda v: v is None or isinstance(v, str))  # noqa: E731


def _safe_positive_integer(value: object) -> bool:
    """Same as TS ``Number.isSafeInteger(v) && v >= 1``: JSON ``3.0`` is the number 3, 2**60 is not safe."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return type(value) is int and 1 <= value <= _MAX_SAFE_INTEGER


_SHAPE = {
    "licenceKey": _string, "issued": lambda v: isinstance(v, bool), "valid": lambda v: isinstance(v, bool),
    "status": _string, "reason": _nullable_string, "assetId": _nullable_string, "transactionId": _string,
    "marketplaceId": _string, "checkedAt": _string, "validFrom": _nullable_string, "validUntil": _nullable_string,
    "productRef": _nullable_string, "buyerOrganizationId": _nullable_string, "licenceHolderId": _nullable_string,
    "revision": lambda v: v is None or _safe_positive_integer(v),
}
_EXPECTATIONS = (("marketplaceId", "marketplace_id", "marketplace_mismatch"), ("productRef", "product_ref", "product_mismatch"),
                 ("assetId", "asset_id", "asset_mismatch"),
                 ("buyerOrganizationId", "buyer_organization_id", "buyer_organization_mismatch"),
                 ("licenceHolderId", "licence_holder_id", "licence_holder_mismatch"))


def evaluate_verify_response(body: object, licence_key: str, expect: VerifyExpectation, now: datetime) -> VerifyResult:
    """Evaluates a 200 verification body against the requested key, trusted expectations and the clock."""
    if not isinstance(expect, VerifyExpectation):
        raise LicenChainConfigError("expect must be a VerifyExpectation built from your trusted records")
    parts = parse_licence_key(licence_key)
    if parts is None or parts.key != licence_key:
        raise LicenChainConfigError("licence_key must be canonical (see parse_licence_key)")
    if not isinstance(now, datetime) or now.utcoffset() is None:
        return _unavailable("clock_invalid")
    now = now.replace(microsecond=now.microsecond // 1000 * 1000)  # millisecond clock, like Date
    if not isinstance(body, dict):
        return _unavailable("malformed_response")
    if body.get("schemaVersion") != "1.0":
        return _unavailable("schema_version_unsupported" if isinstance(body.get("schemaVersion"), str) else "malformed_response")
    if any(name not in body or not check(body[name]) for name, check in _SHAPE.items()):
        return _unavailable("malformed_response")
    checked_at = parse_timestamp(body["checkedAt"])
    valid_from = None if body["validFrom"] is None else parse_timestamp(body["validFrom"])
    valid_until = None if body["validUntil"] is None else parse_timestamp(body["validUntil"])
    if checked_at is None or (body["validFrom"] is not None and valid_from is None) \
            or (body["validUntil"] is not None and valid_until is None):
        return _unavailable("malformed_response")
    if body["licenceKey"] != licence_key:
        return _unavailable("response_mismatch")
    age = now - checked_at
    if age > CHECKED_AT_MAX_AGE or age < -CHECKED_AT_MAX_FUTURE:
        return _unavailable("stale_response")
    if body["issued"] is not True:
        return _deny("not_issued")
    for wire, attr, reason in _EXPECTATIONS:
        expected = getattr(expect, attr)
        if expected is None:
            continue
        if body[wire] is None:
            return _deny("evidence_missing", wire)
        if body[wire] != expected:
            return _deny(reason)
    if body["status"] != "active":
        return _deny(body["status"] if body["status"] in _KNOWN_STATUSES else "status_unknown")
    if body["valid"] is not True:
        return _deny("not_valid")
    if body["revision"] is None:
        return _deny("evidence_missing", "revision")
    if valid_from is not None and now < valid_from:
        return _deny("not_yet_valid")
    if valid_until is not None and now >= valid_until:
        return _deny("expired")
    return VerifyResult("allowed", "active", licence=VerifiedLicence(
        licence_key, body["marketplaceId"], body["productRef"], body["assetId"], body["transactionId"],
        body["buyerOrganizationId"], body["licenceHolderId"], valid_from, valid_until, int(body["revision"]), checked_at))


def verify_licence(config: ClientConfig, licence_key: str, expect: VerifyExpectation) -> VerifyResult:
    if not isinstance(expect, VerifyExpectation):
        raise LicenChainConfigError("expect must be a VerifyExpectation built from your trusted records")
    parsed = parse_licence_key(licence_key)
    if parsed is None:
        return _deny("invalid_licence_key")
    result = send(config, "POST", VERIFY_PATH, body={"licenceKey": parsed.key})
    try:
        now = config.clock()
    except Exception:  # noqa: BLE001 - a broken clock never authorizes
        return _unavailable("clock_invalid")
    if result.kind in ("credential", "timeout", "network"):
        return _unavailable({"credential": "credential_unavailable", "timeout": "timeout",
                             "network": "network_error"}[result.kind])
    if result.kind == "redirect":
        return _unavailable("redirect", result.status)
    if result.kind == "too_large":
        return _unavailable("response_too_large", result.status)
    payload = parse_json(result.text)
    if result.status == 200:
        return evaluate_verify_response(payload, parsed.key, expect, now)
    code = payload.get("error") if isinstance(payload, dict) and isinstance(payload.get("error"), str) else None
    status = result.status
    if status == 401:
        if config.on_unauthorized is not None:
            try:
                config.on_unauthorized()
            except Exception:  # noqa: BLE001 - a failing hook never changes the result
                pass
        return _unavailable("unauthorized", status)
    if status == 404 and code == "licence_not_found":
        return _deny("licence_not_found")
    if status == 400 and code == "invalid_licence_key":
        return _deny("invalid_licence_key")
    mapped = {(404, "not_found"): "verification_disabled", (400, "invalid_body"): "invalid_request",
              (413, "payload_too_large"): "payload_too_large"}.get((status, code))
    if mapped:
        return _unavailable(mapped, status)
    if status == 429:
        aware = isinstance(now, datetime) and now.utcoffset() is not None
        return _unavailable("rate_limited", status, retry_after_seconds(result.headers, now) if aware else None)
    if status == 503 and code is not None:
        return _unavailable("verification_unavailable", status)
    return _unavailable("http_error", status)
