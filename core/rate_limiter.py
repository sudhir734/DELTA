import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class SlidingWindowRateLimiter:
    """Thread- and async-safe sliding-window per-user rate limiter."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float = 60.0,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be a positive integer.")
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a positive number.")
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._requests: dict[int | str, deque[float]] = {}

    @property
    def max_requests(self) -> int:
        return self._max_requests

    @property
    def window_seconds(self) -> float:
        return self._window_seconds

    def check_and_consume(self, user_id: int | str) -> RateLimitDecision:
        """Consume one request slot for ``user_id`` if within the window limit."""
        if isinstance(user_id, int):
            if isinstance(user_id, bool) or user_id <= 0:
                raise ValueError("user_id must be a positive integer.")
            key: int | str = user_id
        elif isinstance(user_id, str):
            key = user_id.strip()
            if not key:
                raise ValueError("identity must be a non-empty string.")
        else:
            raise TypeError("user_id must be a positive integer or string.")

        with self._lock:
            now = self._clock()
            cutoff = now - self._window_seconds
            bucket = self._requests.get(key)
            if bucket is not None:
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if not bucket:
                    del self._requests[key]
                    bucket = None

            if bucket is not None and len(bucket) >= self._max_requests:
                retry_after = max(
                    1, math.ceil(bucket[0] + self._window_seconds - now)
                )
                return RateLimitDecision(
                    allowed=False,
                    limit=self._max_requests,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )

            if bucket is None:
                bucket = deque()
                self._requests[key] = bucket
            bucket.append(now)

            if len(self._requests) > 1024:
                self._prune_idle_buckets(cutoff)

            return RateLimitDecision(
                allowed=True,
                limit=self._max_requests,
                remaining=self._max_requests - len(bucket),
                retry_after_seconds=0,
            )

    def _prune_idle_buckets(self, cutoff: float) -> None:
        stale_users = [
            uid
            for uid, timestamps in self._requests.items()
            if not timestamps or timestamps[-1] <= cutoff
        ]
        for uid in stale_users:
            del self._requests[uid]
