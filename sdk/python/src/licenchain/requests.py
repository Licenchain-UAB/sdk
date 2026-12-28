"""Licensing Request creation (``POST /api/integrations/v1/licensing-requests``), same semantics as the TS SDK."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal
from urllib.parse import urlsplit

from ._http import ClientConfig, HttpResult, LicenChainConfigError, parse_json, retry_after_seconds, send
from .verify import parse_timestamp

LICENSING_REQUESTS_PATH = "/api/integrations/v1/licensing-requests"
IDEMPOTENCY_KEY_PATTERN = re.compile(r"[A-Za-z0-9_-]{16,128}", re.ASCII)
REQUEST_ID_PATTERN = re.compile(r"lreq_[A-Za-z0-9]{1,64}", re.ASCII)
ORDER_ID_PATTERN = re.compile(r"[A-Za-z0-9._:/-]{1,100}", re.ASCII)
_PRODUCT_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", re.ASCII)
_AMOUNT = re.compile(r"(0|[1-9][0-9]{0,11})\.[0-9]{2}", re.ASCII)
_RETURN_STATE = re.compile(r"[A-Za-z0-9_-]{16,256}", re.ASCII)
_HOST_FORBIDDEN = re.compile(r"[%#/:<>?@\[\]\\^|]")
_ENCODED_DOT = re.compile(r"%2e", re.IGNORECASE)
_UTC = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z", re.ASCII)
# JavaScript's \s set, so local email checks match the TypeScript SDK exactly.
_JS_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_EMAIL = re.compile(f"[^{_JS_SPACE}@]+@[^{_JS_SPACE}@.]+(\\.[^{_JS_SPACE}@.]+)+")
_MISSING = object()
_CLOCK_SKEW = timedelta(seconds=120)
_SHAPE = {"": (("externalOrderId", "productRef", "buyer", "price", "validity"), ("licenceCount", "return")),
          "buyer": (("organizationName", "contactEmail"), ()), "price": (("currency", "netLicensedAmount"), ()),
          "validity": (("validFrom", "validUntil"), ()), "return": (("url", "state"), ())}


@dataclass(frozen=True)
class FieldError:
    field: str
    code: str


@dataclass(frozen=True)
class LicensingRequestCreated:
    request_id: str
    external_order_id: str
    product_ref: str
    terms_version: str
    status: str
    onboarding_url: str = field(repr=False)  # buyer's bearer link: hand to the buyer only, never log
    onboarding_expires_at: datetime
    created_at: datetime


@dataclass(frozen=True)
class CreateLicensingRequestResult:
    """``created``/``replayed``: the request exists. ``invalid``: rejected locally, nothing sent. ``rejected``: definitive
    answer, nothing created. ``conflict``: a request ALREADY exists for this order or key; reconcile, never create
    another. ``unknown``: it may exist; retry later with the SAME key and identical input, or reconcile via status."""
    outcome: Literal["created", "replayed", "invalid", "rejected", "conflict", "unknown"]
    request: LicensingRequestCreated | None = None
    errors: tuple[FieldError, ...] = ()
    code: str | None = None
    reason: str | None = None
    http_status: int | None = None
    retry_after_seconds: int | None = None
    existing_request_id: str | None = None
    trace_id: str | None = None


def new_idempotency_key() -> str:
    """A random Idempotency-Key. Store it with the order BEFORE the first attempt and reuse it for every retry."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


def idempotency_key_for_order(external_order_id: str) -> str:
    """A deterministic Idempotency-Key for one order (same value as the TS SDK), so a crashed worker reuses it."""
    if not isinstance(external_order_id, str) or not ORDER_ID_PATTERN.fullmatch(external_order_id):
        raise LicenChainConfigError("external_order_id is invalid")
    digest = hashlib.sha256(f"licenchain-sdk:licensing-request:v1:{external_order_id}".encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _instant(value: object) -> float | None:
    """Backend-equivalent acceptance: UTC with Z, 1-9 fraction digits; calendar overflow rolls over like Date.parse."""
    match = _UTC.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match[i]) for i in range(1, 7))
    fraction = match[7] or "0"
    midnight = hour == 24 and minute == 0 and second == 0 and int(fraction) == 0  # V8 accepts only T24:00:00
    if not (1 <= month <= 12 and 1 <= day <= 31 and (hour <= 23 or midnight) and minute <= 59 and second <= 59):
        return None
    y = year - (month <= 2)  # days from 1970-01-01 in the proleptic Gregorian calendar, valid for year 0 too
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    days = era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468
    return days * 86400 + hour * 3600 + minute * 60 + second + int(fraction[:3].ljust(3, "0")) / 1000


def _js_length(value: str) -> int:
    return len(value.encode("utf-16-le", "surrogatepass")) // 2  # UTF-16 code units, like String.length


def _is_return_destination(value: str) -> bool:
    """Canonical HTTPS origin/path, without navigation or normalization. The backend checks the exact allowlist.

    WHATWG serializers (used by the backend and TS SDK) normalize case, default ports, dot segments, numeric
    hosts and path encoding. Reject those noncanonical forms rather than rewriting the URL or trusting the caller.
    """
    if (len(value) > 2048 or not value.startswith("https://") or any(c in value for c in "?#*\\")
            or any(not 0x21 <= ord(c) <= 0x7e for c in value)):
        return False
    try:
        parts = urlsplit(value)
        host = parts.hostname
        if (not host or parts.username is not None or parts.password is not None or not parts.path.startswith("/")
                or any(c in parts.path for c in '"<>^`{}')):
            return False
        if parts.netloc.startswith("["):
            if "%" in host:
                return False
            address = ipaddress.IPv6Address(host)
            # Python 3.13+ uses dotted IPv4-mapped formatting; WHATWG always serializes hexadecimal groups.
            mapped = address.ipv4_mapped
            compressed = f"::ffff:{int(mapped) >> 16:x}:{int(mapped) & 0xffff:x}" if mapped is not None else address.compressed
            canonical_host = f"[{compressed}]"
        else:
            if _HOST_FORBIDDEN.search(host):
                return False
            # WHATWG treats a final numeric or hexadecimal label as IPv4, even for shorthand/legacy bases.
            last = (host[:-1] if host.endswith(".") else host).rsplit(".", 1)[-1]
            canonical_host = str(ipaddress.IPv4Address(host)) if last.isdigit() or re.fullmatch(r"0x[0-9a-f]*", last) else host
        port = parts.port
        canonical_netloc = canonical_host + (f":{port}" if port is not None and port != 443 else "")
        if parts.netloc != canonical_netloc:
            return False
        return not any(_ENCODED_DOT.sub(".", segment) in (".", "..") for segment in parts.path.split("/"))
    except (ValueError, UnicodeError):
        return False


def validate_licensing_request(data: object, now: datetime) -> list[FieldError]:
    """Local mirror of the contract rules; LicenChain remains authoritative."""
    errors: list[FieldError] = []
    objs: dict[str, dict] = {}
    for path, (required, optional) in _SHAPE.items():
        value = data if path == "" else objs.get("", {}).get(path, _MISSING)
        if path and value is _MISSING:
            continue
        if not isinstance(value, dict):
            errors.append(FieldError(path or "$", "invalid_type"))
            continue
        objs[path] = value
        at = (lambda k, p=path: f"{p}.{k}" if p else k)
        # Python has no `undefined`: a key that is present (even as None, i.e. JSON null) is a value.
        for k in value:
            if k not in required and k not in optional:
                errors.append(FieldError(at(k), "field_renamed" if k == "quantity" else "unknown_field"))
        errors.extend(FieldError(at(k), "required") for k in required if k not in value)

    def check(path: str, key: str, ok) -> None:
        value = objs.get(path, {}).get(key, _MISSING)
        name = f"{path}.{key}" if path else key
        if value is _MISSING:
            return
        if not isinstance(value, str):
            errors.append(FieldError(name, "invalid_type"))
        elif not ok(value):
            errors.append(FieldError(name, "invalid_format"))

    check("", "externalOrderId", ORDER_ID_PATTERN.fullmatch)
    check("", "productRef", _PRODUCT_REF.fullmatch)
    check("buyer", "organizationName", lambda v: 1 <= _js_length(v) <= 200)
    check("buyer", "contactEmail", lambda v: _js_length(v) <= 254 and _EMAIL.fullmatch(v))
    currency = objs.get("price", {}).get("currency", _MISSING)
    if currency is not _MISSING and currency != "EUR":
        errors.append(FieldError("price.currency", "unsupported_currency" if isinstance(currency, str) else "invalid_type"))
    check("price", "netLicensedAmount", _AMOUNT.fullmatch)
    check("validity", "validFrom", lambda v: _instant(v) is not None)
    check("validity", "validUntil", lambda v: _instant(v) is not None)
    start, end = (_instant(objs.get("validity", {}).get(k)) for k in ("validFrom", "validUntil"))
    if start is not None and end is not None and (end <= start or end <= (now - _CLOCK_SKEW).timestamp()):
        errors.append(FieldError("validity.validUntil", "invalid_period"))
    check("return", "url", _is_return_destination)
    check("return", "state", _RETURN_STATE.fullmatch)
    count = objs.get("", {}).get("licenceCount", _MISSING)
    if count is not _MISSING:
        if isinstance(count, float) and count.is_integer():
            count = int(count)  # JSON 1.0 is the number 1, as in JavaScript
        if type(count) is not int:  # bool is not a number here (True == 1 in Python)
            errors.append(FieldError("licenceCount", "invalid_type"))
        elif count != 1:
            errors.append(FieldError("licenceCount", "licence_count_not_supported"))
    return errors


def transport_failure(result: HttpResult) -> tuple[str, int | None] | None:
    """Transport failures shared by create and status; ``None`` when there is an HTTP response to interpret."""
    return {"credential": ("credential_unavailable", None), "timeout": ("timeout", None),
            "network": ("network_error", None), "redirect": ("redirect", result.status),
            "too_large": ("response_too_large", result.status)}.get(result.kind)


def _created(json: object, body: dict) -> LicensingRequestCreated | str:
    if not isinstance(json, dict) or json.get("schemaVersion") != "1.0" or not isinstance(json.get("onboarding"), dict):
        return "malformed_response"
    onboarding = json["onboarding"]
    expires, created = parse_timestamp(onboarding.get("expiresAt")), parse_timestamp(json.get("createdAt"))
    request_id, url = json.get("requestId"), onboarding.get("url")
    texts = (json.get("termsVersion"), json.get("status"))
    if not isinstance(request_id, str) or not REQUEST_ID_PATTERN.fullmatch(request_id) or expires is None \
            or created is None or not all(isinstance(t, str) and t for t in texts) \
            or not isinstance(url, str) or not url.startswith("https://"):
        return "malformed_response"
    if json.get("externalOrderId") != body["externalOrderId"] or json.get("productRef") != body["productRef"]:
        return "response_mismatch"
    return LicensingRequestCreated(request_id, body["externalOrderId"], body["productRef"], texts[0], texts[1], url,
                                   expires, created)


def create_licensing_request(config: ClientConfig, data: dict, idempotency_key: str) -> CreateLicensingRequestResult:
    """Creates a Licensing Request once per order. Never retries implicitly; never raises for remote outcomes."""
    if not isinstance(idempotency_key, str) or not IDEMPOTENCY_KEY_PATTERN.fullmatch(idempotency_key):
        raise LicenChainConfigError("idempotency_key must match ^[A-Za-z0-9_-]{16,128}$; store it with the order")
    errors = validate_licensing_request(data, config.clock())
    if errors:
        return CreateLicensingRequestResult("invalid", errors=tuple(errors))
    body = {"externalOrderId": data["externalOrderId"], "productRef": data["productRef"],
            "buyer": {k: data["buyer"][k] for k in ("organizationName", "contactEmail")},
            "price": {k: data["price"][k] for k in ("currency", "netLicensedAmount")},
            "validity": {k: data["validity"][k] for k in ("validFrom", "validUntil")},
            **({"licenceCount": 1} if "licenceCount" in data else {}),
            **({"return": {k: data["return"][k] for k in ("url", "state")}} if "return" in data else {})}
    result = send(config, "POST", LICENSING_REQUESTS_PATH, body=body, headers={"Idempotency-Key": idempotency_key})
    failure = transport_failure(result)
    if failure is not None:
        return CreateLicensingRequestResult("unknown", reason=failure[0], http_status=failure[1])
    status, json = result.status, parse_json(result.text)
    if status in (200, 201):
        replay = result.headers.get("idempotent-replayed") == "true"
        parsed = "malformed_response" if status == 200 and not replay else _created(json, body)
        if isinstance(parsed, str):
            return CreateLicensingRequestResult("unknown", reason=parsed, http_status=status)
        return CreateLicensingRequestResult("created" if status == 201 else "replayed", request=parsed)
    problem = json if isinstance(json, dict) else {}
    code = problem.get("code") if isinstance(problem.get("code"), str) else None
    trace = problem.get("traceId") if isinstance(problem.get("traceId"), str) else None
    if status == 429 or status >= 500:
        now = config.clock()
        retry = retry_after_seconds(result.headers, now) if isinstance(now, datetime) else None
        reason = {429: "rate_limited", 503: "service_unavailable"}.get(status, "server_error")
        return CreateLicensingRequestResult("unknown", reason=reason, http_status=status, retry_after_seconds=retry,
                                            trace_id=trace)
    if status == 401 and config.on_unauthorized is not None:
        try:
            config.on_unauthorized()
        except Exception:  # noqa: BLE001 - a failing hook never changes the result
            pass
    if status == 409 and code:
        existing = problem.get("existingRequestId")
        existing = existing if isinstance(existing, str) and REQUEST_ID_PATTERN.fullmatch(existing) else None
        return CreateLicensingRequestResult("conflict", code=code, http_status=409, existing_request_id=existing,
                                            trace_id=trace)
    if status in (400, 401, 403, 404) and code:
        raw_errors = problem.get("errors") if isinstance(problem.get("errors"), list) else []
        field_errors = tuple(FieldError(e["field"], e["code"]) for e in raw_errors
                             if isinstance(e, dict) and isinstance(e.get("field"), str) and isinstance(e.get("code"), str))
        return CreateLicensingRequestResult("rejected", code=code, http_status=status, errors=field_errors, trace_id=trace)
    return CreateLicensingRequestResult("unknown", reason="http_error", http_status=status, trace_id=trace)
