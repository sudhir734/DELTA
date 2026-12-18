import asyncio
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.rate_limiter import SlidingWindowRateLimiter


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_per_user_sliding_window_enforces_limit_and_recovers():
    clock = FakeClock()
    limiter = SlidingWindowRateLimiter(3, 60.0, clock=clock)

    assert limiter.check_and_consume(101).allowed is True
    clock.advance(10.0)
    assert limiter.check_and_consume(101).allowed is True
    clock.advance(10.0)
    third = limiter.check_and_consume(101)
    assert third.allowed is True
    assert third.remaining == 0

    blocked = limiter.check_and_consume(101)
    assert blocked.allowed is False
    assert blocked.remaining == 0
    assert blocked.retry_after_seconds == 40

    clock.advance(40.0)
    recovered = limiter.check_and_consume(101)
    assert recovered.allowed is True
    assert recovered.remaining == 0


def test_rate_limits_are_isolated_between_different_users():
    clock = FakeClock()
    limiter = SlidingWindowRateLimiter(2, 60.0, clock=clock)

    assert limiter.check_and_consume(111).allowed is True
    assert limiter.check_and_consume(111).allowed is True
    assert limiter.check_and_consume(111).allowed is False

    user_two_first = limiter.check_and_consume(222)
    user_two_second = limiter.check_and_consume(222)
    user_two_third = limiter.check_and_consume(222)
    assert user_two_first.allowed is True
    assert user_two_second.allowed is True
    assert user_two_third.allowed is False


def test_concurrent_rate_limit_checks_never_exceed_limit():
    limiter = SlidingWindowRateLimiter(5, 60.0)

    def attempt(_: int) -> bool:
        return limiter.check_and_consume(999).allowed

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(attempt, range(20)))

    assert sum(results) == 5


def test_async_concurrent_rate_limit_checks_never_exceed_limit():
    limiter = SlidingWindowRateLimiter(4, 60.0)

    async def run() -> list[bool]:
        async def hit() -> bool:
            return limiter.check_and_consume(555).allowed

        return await asyncio.gather(*(hit() for _ in range(15)))

    results = asyncio.run(run())
    assert sum(results) == 4


@pytest.mark.parametrize("user_id", [0, -1, True])
def test_invalid_user_id_is_rejected(user_id):
    limiter = SlidingWindowRateLimiter(5, 60.0)
    with pytest.raises(ValueError, match="positive integer"):
        limiter.check_and_consume(user_id)
