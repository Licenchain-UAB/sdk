"""Optional outbound Verify attempt budget, independent of the platform's rate limit."""
from __future__ import annotations

import math
import threading
import time
from typing import Callable, Protocol

from ._http import LicenChainConfigError


class VerificationRateLimiter(Protocol):
    """Return literal True after reserving one actual transport attempt; False refuses the request.

    Never refund failed attempts. Implementations shared across workers must reserve atomically.
    """
    def reserve(self) -> bool: ...


class FixedWindowRateLimiter:
    """Thread-safe process-local fixed window. Inject a shared limiter for a distributed global budget."""
    def __init__(self, limit: int, window_seconds: float, *, clock: Callable[[], float] = time.monotonic) -> None:
        if type(limit) is not int or not 1 <= limit <= 2**53-1 or isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)) \
                or not math.isfinite(window_seconds) or window_seconds <= 0 or not callable(clock):
            raise LicenChainConfigError("limit and window_seconds must be positive")
        self._limit, self._window, self._clock = limit, window_seconds, clock
        self._lock = threading.Lock()
        self._start: float | None = None
        self._last: float | None = None
        self._count = 0

    def reserve(self) -> bool:
        with self._lock:
            now = self._clock()
            if not isinstance(now, (float, int)) or isinstance(now, bool) or not math.isfinite(now) or (self._last is not None and now < self._last):
                return False
            self._last = now
            if self._start is None or now - self._start >= self._window:
                self._start, self._count = now, 0
            if self._count >= self._limit:
                return False
            self._count += 1
            return True
