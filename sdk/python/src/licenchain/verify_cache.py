"""Opt-in, bounded Verify result cache with the same semantics and shared scenarios as the TypeScript SDK."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ._http import LicenChainConfigError
from ._licence_key import parse_licence_key
from .verify import VerifyExpectation, VerifyResult

MAX_POSITIVE_TTL_SECONDS = 60
MAX_NEGATIVE_TTL_SECONDS = 10


@dataclass(frozen=True)
class CachedVerifyResult:
    result: VerifyResult
    from_cache: bool


class CachedVerifier:
    """Caches licence verdicts only (never your IAM decision): ``allowed`` for at most ``positive_ttl_seconds`` counted
    from LicenChain's ``checked_at`` and never past ``valid_until``, business denials for at most
    ``negative_ttl_seconds``, never ``unavailable``. Keys are scoped by environment, YOUR tenant, licence and
    expectation. Ages are also measured on a monotonic clock (a wall clock set backwards cannot extend an entry) and
    ``clear()`` discards checks already in flight. An invalid clock bypasses the cache. Thread-safe; bounded LRU."""

    def __init__(self, client, *, environment: str, positive_ttl_seconds: float = 30, negative_ttl_seconds: float = 5,
                 max_entries: int = 1000, clock: Callable[[], datetime] | None = None) -> None:
        def number(v: object) -> bool:
            return isinstance(v, (int, float)) and not isinstance(v, bool)
        if not callable(getattr(client, "verify_licence", None)) or not isinstance(environment, str) or not environment \
                or not number(positive_ttl_seconds) or not 1 <= positive_ttl_seconds <= MAX_POSITIVE_TTL_SECONDS \
                or not number(negative_ttl_seconds) or not 0 <= negative_ttl_seconds <= MAX_NEGATIVE_TTL_SECONDS \
                or type(max_entries) is not int or not 1 <= max_entries <= 100_000:
            raise LicenChainConfigError("CachedVerifier needs a client, an environment, positive_ttl_seconds 1-60, "
                                        "negative_ttl_seconds 0-10 and max_entries 1-100000")
        self._client, self._environment = client, environment
        self._positive, self._negative = timedelta(seconds=positive_ttl_seconds), timedelta(seconds=negative_ttl_seconds)
        self._max, self._clock = max_entries, clock or (lambda: datetime.now(timezone.utc))
        self._entries: OrderedDict[tuple, tuple[VerifyResult, datetime, datetime, float, float]] = OrderedDict()
        self._lock = threading.Lock()
        self._generation = 0

    def _now(self) -> datetime | None:
        try:
            value = self._clock()
        except Exception:  # noqa: BLE001 - a broken clock only disables caching
            return None
        return value if isinstance(value, datetime) and value.utcoffset() is not None else None

    def _key(self, tenant: str, licence_key: str, expect: VerifyExpectation) -> tuple:
        parsed = parse_licence_key(licence_key)
        return (self._environment, tenant, parsed.key if parsed else licence_key, expect.marketplace_id,
                expect.product_ref, expect.asset_id, expect.buyer_organization_id, expect.licence_holder_id)

    def verify_licence(self, licence_key: str, expect: VerifyExpectation, *, tenant: str) -> CachedVerifyResult:
        if not isinstance(tenant, str) or not tenant:
            raise LicenChainConfigError("tenant must identify your own tenant")
        if not isinstance(expect, VerifyExpectation):
            raise LicenChainConfigError("expect must be a VerifyExpectation built from your trusted records")
        key = self._key(tenant, licence_key, expect)
        wall = self._now()
        if wall is None:
            return CachedVerifyResult(self._client.verify_licence(licence_key, expect), False)
        with self._lock:
            hit = self._entries.get(key)
            # Valid only while wall time moved forward since insertion and the monotonic age is within the TTL.
            if hit is not None and hit[1] <= wall < hit[2] and time.monotonic() - hit[3] <= hit[4]:
                self._entries.move_to_end(key)
                return CachedVerifyResult(hit[0], True)
            self._entries.pop(key, None)
            started = self._generation
        result = self._client.verify_licence(licence_key, expect)
        now = self._now()
        if now is None:
            return CachedVerifyResult(result, False)
        expires, max_age = now, timedelta(0)
        if result.outcome == "allowed" and result.licence is not None:
            max_age = self._positive
            expires = min(now, result.licence.checked_at) + max_age  # the verdict's age counts from checked_at
            if result.licence.valid_until is not None:
                expires = min(expires, result.licence.valid_until)
        elif result.outcome == "denied":
            max_age = self._negative
            expires = now + max_age
        if expires > now:
            with self._lock:
                if started != self._generation:  # a clear() during the call discards its result
                    return CachedVerifyResult(result, False)
                self._entries[key] = (result, now, expires, time.monotonic(), max_age.total_seconds())
                self._entries.move_to_end(key)
                while len(self._entries) > self._max:
                    self._entries.popitem(last=False)
        return CachedVerifyResult(result, False)

    def clear(self) -> None:
        """Drop every entry (e.g. after a revocation webhook or a configuration change)."""
        with self._lock:
            self._generation += 1
            self._entries.clear()
