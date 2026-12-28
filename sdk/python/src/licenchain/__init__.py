"""LicenChain server-side SDK. Credentials stay server-side; every check fails closed."""
from __future__ import annotations

from typing import Any

from ._http import (
    SDK_VERSION, ApiKeySource, ClientConfig, HttpRequest, HttpResponse, LicenChainConfigError, Transport,
    TransportError, TransportTimeout, urllib_transport,
)
from ._licence_key import LicenceKeyParts, licence_fingerprint, parse_licence_key
from .request_status import (
    IssuedLicence, LicensingRequestStatus, LicensingRequestStatusResult, get_licensing_request_status,
)
from .requests import (
    IDEMPOTENCY_KEY_PATTERN, LICENSING_REQUESTS_PATH, CreateLicensingRequestResult, FieldError, LicensingRequestCreated,
    create_licensing_request, idempotency_key_for_order, new_idempotency_key, validate_licensing_request,
)
from .webhook_handler import (
    MAX_ACK_BYTES, LicenceIssuedDecision, LicenceIssuedHandler, StoredDelivery, WebhookResponse, classify_delivery,
    licence_issued_ack, webhook_conflict, webhook_error, webhook_retry_later,
)
from .webhook import (
    LICENCE_ISSUED_EVENT_ID_PREFIX, LICENCE_ISSUED_EVENT_TYPE, MAX_WEBHOOK_BYTES, WEBHOOK_TOLERANCE_SECONDS, IssuedTerms,
    LicenceIssuedEvent, LicenceIssuedExpectation, LicenceIssuedVerification, WebhookSignatureVerification,
    verify_licence_issued_webhook, verify_webhook_signature,
)
from .verify_cache import MAX_NEGATIVE_TTL_SECONDS, MAX_POSITIVE_TTL_SECONDS, CachedVerifier, CachedVerifyResult
from .verify import (
    CHECKED_AT_MAX_AGE, CHECKED_AT_MAX_FUTURE, VERIFY_PATH, VerifiedLicence, VerifyExpectation, VerifyResult,
    evaluate_verify_response, verify_licence,
)

__all__ = [
    "SDK_VERSION", "ApiKeySource", "CHECKED_AT_MAX_AGE", "CHECKED_AT_MAX_FUTURE", "ClientConfig", "HttpRequest", "HttpResponse",
    "LicenChainClient", "LicenChainConfigError", "LicenceKeyParts", "Transport", "TransportError", "TransportTimeout",
    "VERIFY_PATH", "VerifiedLicence", "VerifyExpectation", "VerifyResult", "evaluate_verify_response",
    "licence_fingerprint", "parse_licence_key", "urllib_transport", "IDEMPOTENCY_KEY_PATTERN", "LICENSING_REQUESTS_PATH",
    "CreateLicensingRequestResult", "FieldError", "IssuedLicence", "LicensingRequestCreated", "LicensingRequestStatus",
    "LicensingRequestStatusResult", "idempotency_key_for_order", "new_idempotency_key", "validate_licensing_request",
    "LICENCE_ISSUED_EVENT_ID_PREFIX", "LICENCE_ISSUED_EVENT_TYPE", "MAX_WEBHOOK_BYTES", "WEBHOOK_TOLERANCE_SECONDS",
    "IssuedTerms", "LicenceIssuedEvent", "LicenceIssuedExpectation", "LicenceIssuedVerification",
    "WebhookSignatureVerification", "verify_licence_issued_webhook", "verify_webhook_signature",
    "MAX_ACK_BYTES", "LicenceIssuedDecision", "LicenceIssuedHandler", "StoredDelivery", "WebhookResponse",
    "classify_delivery", "licence_issued_ack", "webhook_conflict", "webhook_error", "webhook_retry_later",
    "MAX_NEGATIVE_TTL_SECONDS", "MAX_POSITIVE_TTL_SECONDS", "CachedVerifier", "CachedVerifyResult",
]


class LicenChainClient:
    """Server-side LicenChain client taking the keyword arguments of :meth:`ClientConfig.create`. Validates
    configuration eagerly; never logs credentials or licence keys."""

    def __init__(self, **options: Any) -> None:
        self._config = ClientConfig.create(**options)

    def __repr__(self) -> str:  # never show the key
        return f"LicenChainClient(origin={self._config.origin!r})"

    def verify_licence(self, licence_key: str, expect: VerifyExpectation) -> VerifyResult:
        """Verifies a licence for the Seller's trusted expectations: ``allowed``, ``denied`` or ``unavailable``."""
        return verify_licence(self._config, licence_key, expect)

    def create_licensing_request(self, data: dict, *, idempotency_key: str) -> CreateLicensingRequestResult:
        """Creates a Licensing Request once per order. On ``unknown``, retry later with the same key and identical data
        (or reconcile via status); never issue a new key for the same order."""
        return create_licensing_request(self._config, data, idempotency_key)

    def get_licensing_request_status(self, request_id: str, *,
                                     expected_external_order_id: str | None = None) -> LicensingRequestStatusResult:
        """Reads a Licensing Request's status, correlated to the request and (optionally) your order."""
        return get_licensing_request_status(self._config, request_id, expected_external_order_id=expected_external_order_id)
