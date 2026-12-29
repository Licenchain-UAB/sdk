"""Opt-in bounded, tenant-scoped Verify cache. Licence verdicts, never IAM decisions."""
from __future__ import annotations

import secrets
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

from ._http import LicenChainConfigError
from ._licence_key import parse_licence_key
from .revision import RevisionProtection, check_minimum_revision, licence_reference
from .verification_policy import DEFAULT_VERIFICATION_POLICY, VerificationPolicy, effective_policy
from .verify import VerifyExpectation, VerifyResult, revalidate_licence

MAX_POSITIVE_TTL_SECONDS = 60
MAX_NEGATIVE_TTL_SECONDS = 10


@dataclass(frozen=True)
class CachedVerifyResult:
    result: VerifyResult
    from_cache: bool


class CachedVerifier:
    """A bounded LRU: allowed for at most 60s from checked_at, never past freshness or valid_until; denied for at
    most 10s; never unavailable. Keys include HMAC reference, trusted expectation, policy, credential version and
    minimum revision. Inject a stable reference secret; by default each process generates an ephemeral cache key.
    Supply a credential-version provider or clear() before rotating credentials. Shared revision protection is
    rechecked on every warm positive hit. Clear/invalidate or credential rotation denies affected in-flight results.
    """
    def __init__(self, client, *, environment: str, positive_ttl_seconds: float = 30, negative_ttl_seconds: float = 5,
                 max_entries: int = 1000, clock: Callable[[], datetime] | None = None,
                 reference_secret: bytes | None = None, credential_version: str | Callable[[], str] = "default",
                 verification_policy: VerificationPolicy = DEFAULT_VERIFICATION_POLICY) -> None:
        def number(v: object) -> bool:
            return isinstance(v, (int, float)) and not isinstance(v, bool)
        if not (callable(getattr(client, "verify", None)) or callable(getattr(client, "verify_licence", None))) \
                or not isinstance(environment, str) or not environment \
                or not number(positive_ttl_seconds) or not 1 <= positive_ttl_seconds <= MAX_POSITIVE_TTL_SECONDS \
                or not number(negative_ttl_seconds) or not 0 <= negative_ttl_seconds <= MAX_NEGATIVE_TTL_SECONDS \
                or type(max_entries) is not int or not 1 <= max_entries <= 100_000:
            raise LicenChainConfigError("CachedVerifier needs a client, an environment, positive_ttl_seconds 1-60, "
                                        "negative_ttl_seconds 0-10 and max_entries 1-100000")
        if not callable(credential_version) and (not isinstance(credential_version, str) or not credential_version):
            raise LicenChainConfigError("credential_version must be a non-empty string or provider")
        self._guard = getattr(client, "revision_protection", None)
        if self._guard is not None and (not isinstance(self._guard, RevisionProtection) or self._guard.environment != environment):
            raise LicenChainConfigError("cache and revision protection must use the same environment")
        self._secret = reference_secret if reference_secret is not None else (self._guard.reference_secret if self._guard else secrets.token_bytes(32))
        if not isinstance(self._secret, bytes) or len(self._secret) < 32:
            raise LicenChainConfigError("reference_secret must contain at least 32 bytes")
        self._credential_version = credential_version
        self._policy = effective_policy(DEFAULT_VERIFICATION_POLICY, verification_policy)
        self._client, self._environment = client, environment
        self._positive, self._negative = timedelta(seconds=positive_ttl_seconds), timedelta(seconds=negative_ttl_seconds)
        self._max, self._clock = max_entries, clock or (lambda: datetime.now(timezone.utc))
        self._entries: OrderedDict[tuple, tuple[VerifyResult, datetime, datetime, float, float]] = OrderedDict()
        self._lock = threading.RLock()
        self._receipts: OrderedDict[int, tuple] = OrderedDict()
        self._scope_epochs: OrderedDict[str, tuple[tuple[str, str], int, int]] = OrderedDict()
        self._sequence = 0
        self._generation = 0

    def _now(self) -> datetime | None:
        try:
            value = self._clock()
            return value if isinstance(value, datetime) and value.utcoffset() is not None else None
        except Exception:
            return None

    def _version(self, override: str | None) -> tuple[str, str] | None:
        try:
            provider = self._credential_version() if callable(self._credential_version) else self._credential_version
            if not isinstance(provider, str) or not provider or (override is not None and (not isinstance(override, str) or not override)):
                return None
            return str.__str__(provider), str.__str__(override) if override is not None else str.__str__(provider)
        except Exception:
            return None

    @staticmethod
    def _known_expectation(expect: VerifyExpectation) -> VerifyExpectation:
        if not isinstance(expect, VerifyExpectation):
            raise LicenChainConfigError("expect must be a VerifyExpectation built from your trusted records")
        # Do not keep the original object: a seller may subclass it and attach sensitive metadata.
        values = (expect.marketplace_id, expect.product_ref, expect.asset_id, expect.buyer_organization_id, expect.licence_holder_id)
        return VerifyExpectation(*(str.__str__(value) if isinstance(value, str) else value for value in values))

    def effective_policy(self, policy: VerificationPolicy | None = None) -> VerificationPolicy:
        result = effective_policy(self._policy, policy)
        policy_of_client = getattr(self._client, "effective_policy", None)
        # A custom verifier may supply a subclass. Reconstruct the supported base policy, never cache its extras.
        return effective_policy(result, policy_of_client(result)) if callable(policy_of_client) else result

    def _key(self, tenant: str, licence_key: str, expect: VerifyExpectation, policy: VerificationPolicy,
             version: tuple[str, str], minimum: int) -> tuple:
        return (licence_reference(licence_key, self._secret, environment=self._environment, tenant=tenant),
                expect, policy, version, minimum)

    @staticmethod
    def _unavailable(reason: str) -> CachedVerifyResult:
        return CachedVerifyResult(VerifyResult("unavailable", reason), False)

    @staticmethod
    def _redact(result: VerifyResult) -> VerifyResult:
        return replace(result, licence=replace(result.licence, licence_key="") if result.licence is not None else None)

    @staticmethod
    def _restore(result: VerifyResult, licence_key: str) -> VerifyResult:
        return replace(result, licence=replace(result.licence, licence_key=licence_key)) if result.licence is not None else result

    def _valid_result(self, result: VerifyResult, key: str, expect: VerifyExpectation, policy: VerificationPolicy,
                      minimum: int, now: datetime | None, tenant: str) -> VerifyResult:
        return revalidate_licence(result, key, expect, now, policy=policy, minimum_revision=minimum,
                                  revision_protection=self._guard, tenant=tenant)

    def _receipt(self, result: VerifyResult, key: tuple, generation: int, expires: datetime,
                 monotonic_expiry: float, scope_epoch: tuple) -> VerifyResult:
        if not result.allowed:
            return result
        # An identity-scoped weak receipt never exposes cache internals, secrets or evidence in a serialized result.
        issued = replace(result)
        identity = id(issued)

        def discard(ref):
            with self._lock:
                current = self._receipts.get(identity)
                if current is not None and current[0] is ref:
                    del self._receipts[identity]

        self._receipts[identity] = (weakref.ref(issued, discard), key, generation, expires, monotonic_expiry, scope_epoch)
        while len(self._receipts) > self._max * 4:
            self._receipts.popitem(last=False)  # too many live concurrent receipts fail closed
        return issued

    def _call_verifier(self, licence_key: str, expect: VerifyExpectation, tenant: str, version: str,
                       minimum: int, policy: VerificationPolicy) -> VerifyResult:
        method = getattr(self._client, "verify", None)
        if callable(method):
            return method(licence_key, expect, tenant=tenant, credential_version=version,
                          minimum_revision=minimum, policy=policy)
        if policy != DEFAULT_VERIFICATION_POLICY or minimum != 1:
            # A legacy two-argument verifier cannot prove it enforced the stricter policy.
            return VerifyResult("unavailable", "verification_unavailable")
        return self._client.verify_licence(licence_key, expect)

    def verify_licence(self, licence_key: str, expect: VerifyExpectation, *, tenant: str,
                       credential_version: str | None = None, minimum_revision: int | None = None,
                       policy: VerificationPolicy | None = None) -> CachedVerifyResult:
        if not isinstance(tenant, str) or not tenant:
            raise LicenChainConfigError("tenant must identify your own tenant")
        expect = self._known_expectation(expect)
        minimum = check_minimum_revision(minimum_revision)
        with self._lock:
            self._sequence += 1
            call_sequence, started = self._sequence, self._generation
        effective = self.effective_policy(policy)
        parsed = parse_licence_key(licence_key)
        if parsed is None:
            return CachedVerifyResult(VerifyResult("denied", "invalid_licence_key"), False)
        version = self._version(credential_version)
        if version is None:
            return self._unavailable("credential_unavailable")
        key, canonical = self._key(tenant, parsed.key, expect, effective, version, minimum), parsed.key
        wall = self._now()
        with self._lock:
            scope = key[0]
            if started != self._generation:
                return self._unavailable("invalidated")
            previous = self._scope_epochs.get(scope)
            if previous is None or previous[0] != version:
                if previous is not None and previous[2] > call_sequence:
                    return self._unavailable("invalidated")  # delayed older version provider cannot replace newer epoch
                current_epoch = (version, call_sequence)
                self._scope_epochs[scope] = (*current_epoch, call_sequence)
                for old in list(self._entries):
                    if old[0] == scope:
                        del self._entries[old]
            else:
                current_epoch = previous[:2]
                self._scope_epochs[scope] = (*current_epoch, max(call_sequence, previous[2]))
            self._scope_epochs.move_to_end(scope)
            while len(self._scope_epochs) > self._max:
                evicted, _ = self._scope_epochs.popitem(last=False)
                self._generation += 1  # old delayed calls must not reinsert an evicted scope epoch
                started = self._generation
                for old in list(self._entries):
                    if old[0] == evicted:
                        del self._entries[old]
            hit = self._entries.get(key)
            if wall is not None and hit is not None and hit[1] <= wall < hit[2] and time.monotonic() - hit[3] <= hit[4]:
                self._entries.move_to_end(key)
            else:
                self._entries.pop(key, None)
                hit = None
        if hit is not None:
            result = self._valid_result(self._restore(hit[0], canonical), canonical, expect, effective, minimum, wall, tenant)
            version_after = self._version(credential_version)
            wall_after = self._now()
            with self._lock:
                if started != self._generation or version_after != version or self._entries.get(key) is not hit or self._scope_epochs.get(scope, ())[:2] != current_epoch:
                    return self._unavailable("invalidated")
                if wall_after is None or wall_after < wall or wall_after >= hit[2] or time.monotonic() - hit[3] > hit[4]:
                    self._entries.pop(key, None)
                    return self._unavailable("stale_response")
                if result.outcome != hit[0].outcome:
                    self._entries.pop(key, None)
                result = self._receipt(result, key, started, hit[2], hit[3] + hit[4], current_epoch)
            return CachedVerifyResult(result, True)

        try:
            remote = self._call_verifier(canonical, expect, tenant, version[1], minimum, effective)
        except Exception:
            remote = VerifyResult("unavailable", "verification_unavailable")
        now = self._now()
        result = self._valid_result(remote, canonical, expect, effective, minimum, now, tenant)
        version_after = self._version(credential_version)
        final_time = self._now()
        if result.allowed:
            if now is None or final_time is None or final_time < now:
                result = VerifyResult("unavailable", "clock_invalid")
            else:
                result = revalidate_licence(result, canonical, expect, final_time, policy=effective, minimum_revision=minimum)
        now = final_time
        with self._lock:
            if started != self._generation or version_after != version or self._scope_epochs.get(scope, ())[:2] != current_epoch:
                return self._unavailable("invalidated")
            if result.outcome == "denied" and result.reason in ("revoked", "suspended") and result.evidence_checked_at is not None:
                for old in list(self._entries):
                    if old[0] == key[0]:
                        del self._entries[old]
                self._generation += 1  # refuse older in-flight approvals across every expectation/version
            if now is None or wall is None or now < wall:
                return self._unavailable("clock_invalid") if result.outcome == "allowed" else CachedVerifyResult(result, False)
            expires, max_age = now, timedelta(0)
            if result.outcome == "allowed" and result.licence is not None:
                max_age = min(self._positive, timedelta(seconds=effective.max_response_age_seconds))
                expires = min(now, result.licence.checked_at) + max_age
                if result.licence.valid_until is not None:
                    expires = min(expires, result.licence.valid_until)
            elif result.outcome == "denied" and result.reason != "revision_rejected":
                max_age = min(self._negative, timedelta(seconds=effective.max_response_age_seconds))
                expires = min(now, result.evidence_checked_at or now) + max_age
                # The same revision can become eligible when its validity window starts.
                if result.evidence_valid_from is not None and result.evidence_valid_from > now:
                    expires = min(expires, result.evidence_valid_from)
            if expires > now:
                self._entries[key] = (self._redact(result), now, expires, time.monotonic(), max_age.total_seconds())
                self._entries.move_to_end(key)
                while len(self._entries) > self._max:
                    self._entries.popitem(last=False)
            if result.allowed and result.licence is not None:
                # Fresh uncached evidence can be used until policy freshness; a warm hit must respect its shorter TTL.
                until = result.licence.checked_at + timedelta(seconds=effective.max_response_age_seconds)
                if result.licence.valid_until is not None:
                    until = min(until, result.licence.valid_until)
                result = self._receipt(result, key, started, until, time.monotonic() + max(0, (until - now).total_seconds()), current_epoch)
        return CachedVerifyResult(result, False)

    def verify(self, licence_key: str, expect: VerifyExpectation, *, tenant: str | None = None,
               credential_version: str | None = None, minimum_revision: int | None = None,
               policy: VerificationPolicy | None = None) -> VerifyResult:
        """Normalized verifier interface: no second network call, no cache metadata in the adapter."""
        if tenant is None:
            raise LicenChainConfigError("tenant must identify your own tenant")
        return self.verify_licence(licence_key, expect, tenant=tenant, credential_version=credential_version,
                                   minimum_revision=minimum_revision, policy=policy).result

    def check_current(self, result: VerifyResult, licence_key: str, expect: VerifyExpectation, *, tenant: str | None = None,
                      credential_version: str | None = None, minimum_revision: int | None = None,
                      policy: VerificationPolicy | None = None) -> VerifyResult:
        """Revalidate the cache/transport receipt after seller callbacks; never send a second Verify."""
        if not result.allowed:
            return result
        version = self._version(credential_version)
        if tenant is None or version is None:
            return VerifyResult("unavailable", "invalidated")
        try:
            expect = self._known_expectation(expect)
            effective = self.effective_policy(policy)
            minimum = check_minimum_revision(minimum_revision)
            key = self._key(tenant, licence_key, expect, effective, version, minimum)
        except Exception:
            return VerifyResult("unavailable", "invalidated")
        with self._lock:
            receipt = self._receipts.get(id(result))
        if receipt is None or receipt[0]() is not result or receipt[1] != key:
            return VerifyResult("unavailable", "invalidated")
        before = self._now()
        current = self._valid_result(result, licence_key, expect, effective, minimum, before, tenant)
        version_after = self._version(credential_version)
        now = self._now()
        if current.allowed:
            if before is None or now is None or now < before:
                return VerifyResult("unavailable", "clock_invalid")
            current = revalidate_licence(current, licence_key, expect, now, policy=effective, minimum_revision=minimum)
        with self._lock:
            if receipt[2] != self._generation or version_after != version or self._scope_epochs.get(key[0], ())[:2] != receipt[5]:
                return VerifyResult("unavailable", "invalidated")
            if now is None or now >= receipt[3] or time.monotonic() >= receipt[4]:
                return VerifyResult("unavailable", "stale_response")
        return current

    def clear(self) -> None:
        """Drop all cached verdicts, denying already in-flight responses. Retain revision protection state."""
        with self._lock:
            self._generation += 1
            self._entries.clear()
            self._receipts.clear()
            self._scope_epochs.clear()

    def invalidate(self, licence_key: str, *, tenant: str) -> None:
        """Drop all verdicts for one environment/tenant/licence. Conservatively invalidate all in-flight checks."""
        reference = licence_reference(licence_key, self._secret, environment=self._environment, tenant=tenant)
        with self._lock:
            self._generation += 1
            self._scope_epochs.pop(reference, None)
            for key in list(self._entries):
                if key[0] == reference:
                    del self._entries[key]
