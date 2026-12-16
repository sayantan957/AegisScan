"""Thread-safe sliding-window rate limiter utility for AegisScan routes."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window counter."""

    def __init__(self, window_seconds: float = 60.0) -> None:
        self._window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: object, limit: int) -> bool:
        """Record an event if under `limit` in the active window; return True if permitted."""
        if limit <= 0:
            return False
        bucket_key = str(key)
        now = time.monotonic()
        with self._lock:
            window = self._buckets[bucket_key]
            while window and now - window[0] > self._window_seconds:
                window.popleft()
            if len(window) >= limit:
                return False
            window.append(now)
            return True
