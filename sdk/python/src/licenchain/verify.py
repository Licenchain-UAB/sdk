"""Fail-closed licence verification (``POST /api/integrations/v1/licenses/verify``), same semantics as the TS SDK."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field as dc_field, replace
from typing import Protocol
from datetime import datetime, timedelta
from typing import Literal

from ._http import ClientConfig, LicenChainConfigError, parse_json, retry_after_seconds, send
from ._licence_key import parse_licence_key
from .revision import RevisionProtection, check_minimum_revision
from .rate_limit import VerificationRateLimiter
from .verification_policy import DEFAULT_VERIFICATION_POLICY, VerificationPolicy, effective_policy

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
    licence_key: str = dc_field(repr=False)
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
    evidence_checked_at: datetime | None = dc_field(default=None, repr=False, compare=False)
    evidence_valid_from: datetime | None = dc_field(default=None, repr=False, compare=False)
    evidence_valid_until: datetime | None = dc_field(default=None, repr=False, compare=False)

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


class LicenceVerifier(Protocol):
    """Server-side normalized verifier interface. Implementations must honour policy, binding & revision checks."""
    def verify(self, licence_key: str, expect: VerifyExpectation, *, tenant: str | None = None,
               credential_version: str | None = None, minimum_revision: int | None = None,
               policy: VerificationPolicy | None = None) -> VerifyResult: ...


def evaluate_verify_response(body: object, licence_key: str, expect: VerifyExpectation, now: datetime, *,
                             policy: VerificationPolicy = DEFAULT_VERIFICATION_POLICY,
                             minimum_revision: int | None = None) -> VerifyResult:
    """Evaluates an already parsed 200 body. Use the client for strict validation of raw JSON and duplicate keys."""
    return _evaluate(body, licence_key, expect, now, effective_policy(DEFAULT_VERIFICATION_POLICY, policy),
                     check_minimum_revision(minimum_revision))


def _evaluate(body: object, licence_key: str, expect: VerifyExpectation, now: datetime, policy: VerificationPolicy,
              minimum_revision: int, observe: Callable[[int, bool], bool] | None = None) -> VerifyResult:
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
    if policy.strict_json and set(body) != {"schemaVersion", *_SHAPE}:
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
    if age > timedelta(seconds=policy.max_response_age_seconds) or age < -timedelta(seconds=policy.max_future_skew_seconds):
        return _unavailable("stale_response")
    if body["issued"] is not True:
        return _deny("not_issued")
    for wire, attr, reason in _EXPECTATIONS:
        expected = getattr(expect, attr)
        if expected is None:
            if policy.require_expected_identity_fields:
                return _deny("evidence_missing", wire)
            continue
        if body[wire] is None:
            return _deny("evidence_missing", wire)
        if body[wire] != expected:
            return _deny(reason)
    def decline(reason: str, field: str | None = None) -> VerifyResult:
        return replace(_deny(reason, field), evidence_checked_at=checked_at,
                       evidence_valid_from=valid_from, evidence_valid_until=valid_until)

    status = body["status"]
    revision = int(body["revision"]) if body["revision"] is not None else None
    # Only authenticated, fresh, identity-matched and internally coherent lifecycle evidence advances the store.
    # A withdrawal is sticky at its revision; temporal expiry is not a permanent withdrawal.
    dates_ok = ((valid_from is None or valid_from <= now) and (valid_until is None or now < valid_until)
                and (not policy.require_validity_dates or (valid_from is not None and valid_until is not None)))
    coherent = ((status == "active" and body["valid"] is True and dates_ok) or
                (status in {"revoked", "suspended", "expired", "not_yet_valid"} and body["valid"] is False))
    if observe is not None and revision is not None and coherent and (valid_from is None or valid_until is None or valid_from < valid_until):
        try:
            accepted = observe(revision, status in {"revoked", "suspended"})
        except Exception:  # an unavailable persistent store must never authorize
            return _unavailable("revision_store_unavailable")
        if status == "active" and accepted is not True:
            return decline("revision_rejected")
    if status != "active":
        return decline(status if status in _KNOWN_STATUSES else "status_unknown")
    if policy.require_validity_dates and (valid_from is None or valid_until is None):
        return decline("evidence_missing", "validFrom" if valid_from is None else "validUntil")
    if body["valid"] is not True:
        return decline("not_valid")
    if revision is None:
        return decline("evidence_missing", "revision")
    if revision < minimum_revision:
        return decline("revision_rejected")
    if valid_from is not None and now < valid_from:
        return decline("not_yet_valid")
    if valid_until is not None and now >= valid_until:
        return decline("expired")
    if valid_from is not None and valid_until is not None and valid_from >= valid_until:
        return decline("not_valid")
    return VerifyResult("allowed", "active", licence=VerifiedLicence(
        licence_key, body["marketplaceId"], body["productRef"], body["assetId"], body["transactionId"],
        body["buyerOrganizationId"], body["licenceHolderId"], valid_from, valid_until, revision, checked_at))


def revalidate_licence(result: VerifyResult, licence_key: str, expect: VerifyExpectation, now: datetime | None, *,
                       policy: VerificationPolicy = DEFAULT_VERIFICATION_POLICY, minimum_revision: int = 1,
                       revision_protection: RevisionProtection | None = None, tenant: str | None = None) -> VerifyResult:
    """Revalidate already verified evidence without HTTP. Used just before a protected tool executes."""
    if not isinstance(result, VerifyResult) or result.outcome not in ("allowed", "denied", "unavailable"):
        return _unavailable("malformed_response")
    if result.outcome != "allowed":
        # A seller-provided verifier may carry arbitrary error text: keep only documented safe metadata.
        denied = {"invalid_licence_key", "licence_not_found", "not_issued", "not_valid", "status_unknown",
                  "suspended", "revoked", "expired", "not_yet_valid", "unverified", "marketplace_mismatch",
                  "product_mismatch", "asset_mismatch", "buyer_organization_mismatch", "licence_holder_mismatch",
                  "evidence_missing", "revision_rejected"}
        unavailable = {"unauthorized", "verification_disabled", "invalid_request", "payload_too_large", "rate_limited",
                       "verification_unavailable", "http_error", "redirect", "response_too_large", "timeout", "network_error",
                       "credential_unavailable", "malformed_response", "schema_version_unsupported", "response_mismatch",
                       "stale_response", "clock_invalid", "revision_store_unavailable", "rate_limiter_unavailable", "invalidated"}
        reason_set, fallback = (denied, "not_valid") if result.outcome == "denied" else (unavailable, "verification_unavailable")
        reason = result.reason if isinstance(result.reason, str) and result.reason in reason_set else fallback
        def timestamp(value):
            try:
                return value if isinstance(value, datetime) and value.utcoffset() is not None else None
            except Exception:
                return None
        return VerifyResult(result.outcome, reason,
            field=result.field if isinstance(result.field, str) and result.field in _SHAPE else None,
            http_status=result.http_status if type(result.http_status) is int and 100 <= result.http_status <= 599 else None,
            retry_after_seconds=result.retry_after_seconds if type(result.retry_after_seconds) is int and 0 <= result.retry_after_seconds <= 3600 else None,
            evidence_checked_at=timestamp(result.evidence_checked_at), evidence_valid_from=timestamp(result.evidence_valid_from),
            evidence_valid_until=timestamp(result.evidence_valid_until))
    licence = result.licence
    parsed = parse_licence_key(licence_key)
    if parsed is None or not isinstance(licence, VerifiedLicence) or licence.licence_key != parsed.key or licence.status != "active" or result.reason != "active":
        return _unavailable("malformed_response")
    if now is None or not isinstance(now, datetime) or now.utcoffset() is None:
        return _unavailable("clock_invalid")
    try:
        current = evaluate_verify_response({"schemaVersion": "1.0", "licenceKey": licence.licence_key, "issued": True,
            "valid": True, "status": licence.status, "reason": None, "assetId": licence.asset_id,
            "transactionId": licence.transaction_id, "marketplaceId": licence.marketplace_id,
            "checkedAt": licence.checked_at.isoformat(), "validFrom": licence.valid_from.isoformat() if licence.valid_from else None,
            "validUntil": licence.valid_until.isoformat() if licence.valid_until else None, "productRef": licence.product_ref,
            "buyerOrganizationId": licence.buyer_organization_id, "licenceHolderId": licence.licence_holder_id,
            "revision": licence.revision}, parsed.key, expect, now, policy=policy, minimum_revision=minimum_revision)
    except Exception:
        return _unavailable("malformed_response")
    if not current.allowed:
        return current
    if revision_protection is not None:
        try:
            if tenant is None or not revision_protection.check(parsed.key, tenant, licence.revision, minimum_revision):
                return _deny("revision_rejected")
        except Exception:
            return _unavailable("revision_store_unavailable")
    return current  # reconstruct only validated known fields; never retain custom subclass extras


def verify_licence(config: ClientConfig, licence_key: str, expect: VerifyExpectation, *,
                   policy: VerificationPolicy = DEFAULT_VERIFICATION_POLICY,
                   tenant: str | None = None, minimum_revision: int | None = None,
                   revision_protection: RevisionProtection | None = None,
                   rate_limiter: VerificationRateLimiter | None = None) -> VerifyResult:
    if not isinstance(expect, VerifyExpectation):
        raise LicenChainConfigError("expect must be a VerifyExpectation built from your trusted records")
    policy = effective_policy(DEFAULT_VERIFICATION_POLICY, policy)
    minimum = check_minimum_revision(minimum_revision)
    if revision_protection is not None and (not isinstance(tenant, str) or not tenant):
        raise LicenChainConfigError("tenant is required for revision protection")
    parsed = parse_licence_key(licence_key)
    if parsed is None:
        return _deny("invalid_licence_key")
    if policy.require_expected_identity_fields:
        for wire, attr, _ in _EXPECTATIONS:
            if getattr(expect, attr) is None:
                return _deny("evidence_missing", wire)
    result = send(config, "POST", VERIFY_PATH, body={"licenceKey": parsed.key},
                  reserve_attempt=rate_limiter.reserve if rate_limiter is not None else None)
    try:
        now = config.clock()
    except Exception:  # noqa: BLE001 - a broken clock never authorizes
        return _unavailable("clock_invalid")
    if result.kind == "local_rate_limited":
        return _unavailable("rate_limited")
    if result.kind == "limiter_unavailable":
        return _unavailable("rate_limiter_unavailable")
    if result.kind in ("credential", "timeout", "network"):
        return _unavailable({"credential": "credential_unavailable", "timeout": "timeout",
                             "network": "network_error"}[result.kind])
    if result.kind == "redirect":
        return _unavailable("redirect", result.status)
    if result.kind == "too_large":
        return _unavailable("response_too_large", result.status)
    if policy.strict_json and result.status == 200 and result.invalid_utf8:
        return _unavailable("malformed_response")
    payload = parse_json(result.text, strict=policy.strict_json and result.status == 200)
    if result.status == 200:
        observe = None
        if revision_protection is not None and tenant is not None:
            observe = lambda revision, withdrawn: revision_protection.observe(parsed.key, tenant, revision, withdrawn, minimum)
        return _evaluate(payload, parsed.key, expect, now, policy, minimum, observe)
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
