"""LicenChain server-side SDK. Credentials stay server-side; every check fails closed."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import replace
from datetime import datetime
import secrets
import threading
import weakref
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
from .rate_limit import FixedWindowRateLimiter, VerificationRateLimiter
from .revision import InMemoryRevisionStore, RevisionProtection, RevisionStore, SQLiteRevisionStore, licence_reference, check_minimum_revision
from .verification_policy import DEFAULT_VERIFICATION_POLICY, STRICT_VERIFICATION_POLICY, VerificationPolicy, effective_policy
from .verify_cache import MAX_NEGATIVE_TTL_SECONDS, MAX_POSITIVE_TTL_SECONDS, CachedVerifier, CachedVerifyResult
from .verify import (
    CHECKED_AT_MAX_AGE, CHECKED_AT_MAX_FUTURE, VERIFY_PATH, LicenceVerifier, VerifiedLicence, VerifyExpectation, VerifyResult,
    evaluate_verify_response, verify_licence, revalidate_licence,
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
    "VerificationPolicy", "DEFAULT_VERIFICATION_POLICY", "STRICT_VERIFICATION_POLICY", "LicenceVerifier",
    "RevisionProtection", "RevisionStore", "SQLiteRevisionStore", "InMemoryRevisionStore", "licence_reference",
    "VerificationRateLimiter", "FixedWindowRateLimiter", "revalidate_licence",
]


class LicenChainClient:
    """Server-side LicenChain client taking the keyword arguments of :meth:`ClientConfig.create`. Validates
    configuration eagerly; never logs credentials or licence keys."""

    def __init__(self, *, verification_policy: VerificationPolicy = DEFAULT_VERIFICATION_POLICY,
                 revision_protection: RevisionProtection | None = None,
                 rate_limiter: VerificationRateLimiter | None = None, **options: Any) -> None:
        self._config = ClientConfig.create(**options)
        self._policy = effective_policy(DEFAULT_VERIFICATION_POLICY, verification_policy)
        if revision_protection is not None and not isinstance(revision_protection, RevisionProtection):
            raise LicenChainConfigError("revision_protection must be a RevisionProtection")
        if rate_limiter is not None and not callable(getattr(rate_limiter, "reserve", None)):
            raise LicenChainConfigError("rate_limiter must implement reserve()")
        self._revision_protection, self._rate_limiter = revision_protection, rate_limiter
        self._receipt_secret = secrets.token_bytes(32)
        self._receipt_lock = threading.RLock()
        self._receipts: OrderedDict[int, tuple] = OrderedDict()

    @property
    def revision_protection(self) -> RevisionProtection | None:
        return self._revision_protection

    def effective_policy(self, policy: VerificationPolicy | None = None) -> VerificationPolicy:
        return effective_policy(self._policy, policy)

    def __repr__(self) -> str:  # never show the key
        return f"LicenChainClient(origin={self._config.origin!r})"

    def verify_licence(self, licence_key: str, expect: VerifyExpectation, *, tenant: str | None = None,
                       credential_version: str | None = None, minimum_revision: int | None = None,
                       policy: VerificationPolicy | None = None) -> VerifyResult:
        """Verifies a licence for the Seller's trusted expectations: ``allowed``, ``denied`` or ``unavailable``."""
        effective, minimum = self.effective_policy(policy), check_minimum_revision(minimum_revision)
        if not isinstance(expect, VerifyExpectation):
            raise LicenChainConfigError("expect must be a VerifyExpectation built from your trusted records")
        expectation = VerifyExpectation(expect.marketplace_id, expect.product_ref, expect.asset_id,
                                        expect.buyer_organization_id, expect.licence_holder_id)
        binding = self._binding(licence_key, expectation, tenant, credential_version, effective, minimum)
        result = verify_licence(self._config, licence_key, expectation, tenant=tenant,
                                minimum_revision=minimum, policy=effective,
                                revision_protection=self._revision_protection, rate_limiter=self._rate_limiter)
        if result.allowed and self._revision_protection is not None:
            # A seller's atomic store can block after the HTTP response was evaluated. Recheck its latest
            # high-water mark and clock before returning an approval, without another network request.
            result = self._fresh_result(result, licence_key, expectation, tenant, effective, minimum)
        if result.allowed and result.licence is not None and binding is not None:
            self._remember(result, binding)
        return result

    def verify(self, licence_key: str, expect: VerifyExpectation, *, tenant: str | None = None,
               credential_version: str | None = None, minimum_revision: int | None = None,
               policy: VerificationPolicy | None = None) -> VerifyResult:
        """Normalized verifier interface; same single Verify request as ``verify_licence``."""
        return self.verify_licence(licence_key, expect, tenant=tenant, credential_version=credential_version,
                                   minimum_revision=minimum_revision, policy=policy)

    def _binding(self, licence_key: str, expect: VerifyExpectation, tenant: str | None,
                 credential_version: str | None, policy: VerificationPolicy, minimum: int) -> tuple | None:
        if any(value is not None and (not isinstance(value, str) or not value) for value in (tenant, credential_version)):
            raise LicenChainConfigError("tenant and credential_version must be non-empty strings when supplied")
        parsed = parse_licence_key(licence_key)
        if parsed is None:
            return None
        # No raw licence identifier stored in the receipt. The per-client random key makes references unlinkable.
        reference = licence_reference(parsed.key, self._receipt_secret, environment=self._config.origin, tenant=tenant or "default")
        return (reference, tenant, credential_version, minimum, policy.max_response_age_seconds,
                policy.max_future_skew_seconds, policy.require_validity_dates, policy.strict_json,
                policy.require_expected_identity_fields, expect.marketplace_id, expect.product_ref, expect.asset_id,
                expect.buyer_organization_id, expect.licence_holder_id)

    def _remember(self, result: VerifyResult, binding: tuple) -> None:
        if result.licence is None:
            return
        identity = id(result)
        evidence = replace(result, licence=replace(result.licence, licence_key=""))

        def discard(ref):
            with self._receipt_lock:
                current = self._receipts.get(identity)
                if current is not None and current[0] is ref:
                    del self._receipts[identity]

        with self._receipt_lock:
            self._receipts[identity] = (weakref.ref(result, discard), binding, evidence)
            while len(self._receipts) > 4000:
                self._receipts.popitem(last=False)  # forgotten receipts cannot authorize; no unbounded retained evidence

    def _fresh_result(self, result: VerifyResult, licence_key: str, expect: VerifyExpectation, tenant: str | None,
                      effective: VerificationPolicy, minimum: int) -> VerifyResult:
        try:
            before = self._config.clock()
            current = revalidate_licence(result, licence_key, expect, before, policy=effective,
                                         minimum_revision=minimum, revision_protection=self._revision_protection,
                                         tenant=tenant)
            if not current.allowed:
                return current
            after = self._config.clock()
            if not isinstance(before, datetime) or not isinstance(after, datetime) or after.utcoffset() is None or after < before:
                return VerifyResult("unavailable", "clock_invalid")
            return revalidate_licence(current, licence_key, expect, after, policy=effective, minimum_revision=minimum)
        except Exception:
            return VerifyResult("unavailable", "clock_invalid")

    def check_current(self, result: VerifyResult, licence_key: str, expect: VerifyExpectation, *, tenant: str | None = None,
                      credential_version: str | None = None, minimum_revision: int | None = None,
                      policy: VerificationPolicy | None = None) -> VerifyResult:
        """Final non-transport guard. Only this client's original result with its exact request binding is eligible."""
        if not isinstance(result, VerifyResult) or not result.allowed:
            return VerifyResult("unavailable", "invalidated")
        with self._receipt_lock:
            receipt = self._receipts.get(id(result))
        if receipt is None or receipt[0]() is not result:
            return VerifyResult("unavailable", "invalidated")
        try:
            effective, minimum = self.effective_policy(policy), check_minimum_revision(minimum_revision)
            if self._binding(licence_key, expect, tenant, credential_version, effective, minimum) != receipt[1]:
                return VerifyResult("unavailable", "invalidated")
            canonical = parse_licence_key(licence_key)
            if canonical is None or receipt[2].licence is None:
                return VerifyResult("unavailable", "invalidated")
            original = replace(receipt[2], licence=replace(receipt[2].licence, licence_key=canonical.key))
            if original != result:
                return VerifyResult("unavailable", "invalidated")
            current = self._fresh_result(original, canonical.key, expect, tenant, effective, minimum)
            return result if current.allowed else current
        except Exception:
            return VerifyResult("unavailable", "invalidated")

    def create_licensing_request(self, data: dict, *, idempotency_key: str) -> CreateLicensingRequestResult:
        """Creates a Licensing Request once per order. On ``unknown``, retry later with the same key and identical data
        (or reconcile via status); never issue a new key for the same order."""
        return create_licensing_request(self._config, data, idempotency_key)

    def get_licensing_request_status(self, request_id: str, *,
                                     expected_external_order_id: str | None = None) -> LicensingRequestStatusResult:
        """Reads a Licensing Request's status, correlated to the request and (optionally) your order."""
        return get_licensing_request_status(self._config, request_id, expected_external_order_id=expected_external_order_id)
