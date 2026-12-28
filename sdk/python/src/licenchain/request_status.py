"""Request Status (``GET /api/integrations/v1/licensing-requests/{requestId}``), same semantics as the TS SDK."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from ._http import ClientConfig, LicenChainConfigError, parse_json, retry_after_seconds, send
from ._licence_key import parse_licence_key
from .requests import LICENSING_REQUESTS_PATH, ORDER_ID_PATTERN, REQUEST_ID_PATTERN, transport_failure
from .verify import parse_timestamp

_STATES = {"pending_onboarding", "pending_issuance", "issued", "failed"}
_KEYS = {"requestId", "status", "createdAt", "updatedAt", "externalOrderRef", "licence"}


@dataclass(frozen=True)
class IssuedLicence:
    licence_key: str
    chain_id: int
    issued_at: datetime


@dataclass(frozen=True)
class LicensingRequestStatus:
    request_id: str
    status: Literal["pending_onboarding", "pending_issuance", "issued", "failed"]
    created_at: datetime
    updated_at: datetime
    external_order_ref: str | None = None
    licence: IssuedLicence | None = field(default=None)  # present exactly when status is issued


@dataclass(frozen=True)
class LicensingRequestStatusResult:
    """``found`` carries a validated status; ``not_found`` means no such request for this Seller key."""
    outcome: Literal["found", "not_found", "unavailable"]
    request: LicensingRequestStatus | None = None
    reason: str | None = None
    http_status: int | None = None
    retry_after_seconds: int | None = None


def _parse(json: object, request_id: str, expected_order: str | None) -> LicensingRequestStatus | str:
    if not isinstance(json, dict) or set(json) - _KEYS:
        return "malformed_response"
    created, updated = parse_timestamp(json.get("createdAt")), parse_timestamp(json.get("updatedAt"))
    status, order, licence = json.get("status"), json.get("externalOrderRef"), json.get("licence")
    # Present-but-null is not absent (JSON semantics, as in the TS SDK).
    if not isinstance(status, str) or status not in _STATES or created is None or updated is None or ("externalOrderRef" in json and not isinstance(order, str)):
        return "malformed_response"
    if json.get("requestId") != request_id or (expected_order is not None and order != expected_order):
        return "response_mismatch"
    if (status == "issued") != ("licence" in json):
        return "malformed_response"  # never surface a licence unless issued, never trust issued without one
    issued = None
    if "licence" in json:
        if not isinstance(licence, dict) or set(licence) - {"licenceKey", "chainId", "issuedAt"}:
            return "malformed_response"
        key, issued_at = parse_licence_key(licence.get("licenceKey")), parse_timestamp(licence.get("issuedAt"))
        chain = licence.get("chainId")
        chain = int(chain) if isinstance(chain, float) and chain.is_integer() else chain  # JSON 1.0 is the number 1
        if key is None or key.key != licence.get("licenceKey") or type(chain) is not int or key.chain_id != chain \
                or issued_at is None:
            return "malformed_response"
        issued = IssuedLicence(key.key, key.chain_id, issued_at)
    return LicensingRequestStatus(request_id, status, created, updated, order, issued)


def get_licensing_request_status(config: ClientConfig, request_id: str, *,
                                 expected_external_order_id: str | None = None) -> LicensingRequestStatusResult:
    """Reads a Licensing Request's status (polling with backoff, reconciling ``unknown`` creations)."""
    if not isinstance(request_id, str) or not REQUEST_ID_PATTERN.fullmatch(request_id):
        raise LicenChainConfigError("request_id must match ^lreq_[A-Za-z0-9]{1,64}$")
    order = expected_external_order_id
    if order is not None and (not isinstance(order, str) or not ORDER_ID_PATTERN.fullmatch(order)):
        raise LicenChainConfigError("expected_external_order_id must be your order id (omit it to skip correlation)")
    result = send(config, "GET", f"{LICENSING_REQUESTS_PATH}/{request_id}")
    failure = transport_failure(result)
    if failure is not None:
        return LicensingRequestStatusResult("unavailable", reason=failure[0], http_status=failure[1])
    status, json = result.status, parse_json(result.text)
    code = json.get("code") if isinstance(json, dict) and isinstance(json.get("code"), str) else None
    if status == 200:
        parsed = _parse(json, request_id, order)
        if isinstance(parsed, str):
            return LicensingRequestStatusResult("unavailable", reason=parsed, http_status=status)
        return LicensingRequestStatusResult("found", request=parsed)
    if status == 404 and code == "request_not_found":
        return LicensingRequestStatusResult("not_found")
    if status == 401:
        if config.on_unauthorized is not None:
            try:
                config.on_unauthorized()
            except Exception:  # noqa: BLE001 - a failing hook never changes the result
                pass
        return LicensingRequestStatusResult("unavailable", reason="unauthorized", http_status=status)
    if status == 403 and code == "forbidden":
        return LicensingRequestStatusResult("unavailable", reason="forbidden", http_status=status)
    if status == 400 and code is not None:
        return LicensingRequestStatusResult("unavailable", reason="invalid_request", http_status=status)
    if status in (429, 503):
        now = config.clock()
        retry = retry_after_seconds(result.headers, now) if isinstance(now, datetime) else None
        reason = "rate_limited" if status == 429 else "service_unavailable"
        return LicensingRequestStatusResult("unavailable", reason=reason, http_status=status, retry_after_seconds=retry)
    return LicensingRequestStatusResult("unavailable", reason="http_error", http_status=status)
