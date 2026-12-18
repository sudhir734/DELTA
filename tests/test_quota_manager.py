import asyncio
from datetime import UTC, datetime, timedelta

from core.quota import ProviderQuotaConfig, ProviderQuotaManager, parse_retry_after


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start
        self.wall = datetime(2026, 12, 17, 9, 0, tzinfo=UTC)

    def monotonic(self) -> float:
        return self.now

    def wall_clock(self) -> datetime:
        return self.wall

    def advance(self, seconds: float) -> None:
        self.now += seconds
        self.wall += timedelta(seconds=seconds)


def test_provider_quota_exhaustion_warning_and_concurrency_safety():
    clock = FakeClock()
    emitted = []

    async def sink(event):
        emitted.append(event)
        return True

    manager = ProviderQuotaManager(
        {
            "VirusTotal": ProviderQuotaConfig(
                limit=5, window_seconds=60.0, warning_ratio=0.8
            ),
            "OtherProvider": ProviderQuotaConfig(limit=2, window_seconds=60.0),
        },
        clock=clock.monotonic,
        wall_clock=clock.wall_clock,
        event_callback=sink,
    )

    async def run():
        acquisitions = await asyncio.gather(
            *(manager.acquire("VirusTotal", correlation_id="c-vt") for _ in range(8))
        )
        other = await manager.acquire("OtherProvider", correlation_id="c-other")
        return acquisitions, other

    acquisitions, other = asyncio.run(run())

    allowed = [item for item in acquisitions if item.allowed]
    denied = [item for item in acquisitions if not item.allowed]
    assert len(allowed) == 5
    assert len(denied) == 3
    assert other.allowed is True
    assert [e.event_type for e in emitted] == ["quota_warning", "quota_exhausted"]
    assert emitted[0].used == 4
    assert emitted[0].limit == 5
    assert emitted[0].remaining == 1
    assert emitted[1].used == 5
    assert emitted[1].remaining == 0

    clock.advance(60.0)
    after_window = asyncio.run(manager.acquire("VirusTotal"))
    assert after_window.allowed is True


def test_http_429_and_retry_after_set_cooldown_and_emit_event():
    clock = FakeClock()
    emitted = []

    async def sink(event):
        emitted.append(event)
        return True

    manager = ProviderQuotaManager(
        clock=clock.monotonic,
        wall_clock=clock.wall_clock,
        event_callback=sink,
    )

    async def run():
        first = await manager.acquire("VirusTotal", correlation_id="corr-429")
        assert first.allowed is True
        retry_after, _ = await manager.record_upstream_response(
            "VirusTotal",
            status_code=429,
            headers={
                "Retry-After": "15",
                "X-RateLimit-Limit": "100",
                "X-RateLimit-Remaining": "0",
            },
            correlation_id="corr-429",
        )
        blocked = await manager.acquire("VirusTotal", correlation_id="corr-blocked")
        clock.advance(15.0)
        unblocked = await manager.acquire("VirusTotal", correlation_id="corr-ok")
        snapshot = await manager.get_snapshot("VirusTotal")
        return retry_after, blocked, unblocked, snapshot

    retry_after, blocked, unblocked, snapshot = asyncio.run(run())

    assert retry_after == 15.0
    assert blocked.allowed is False
    assert blocked.retry_after_seconds == 15.0
    assert unblocked.allowed is True
    assert snapshot.upstream_limit == 100
    assert len(emitted) == 1
    assert emitted[0].event_type == "provider_rate_limited"
    assert emitted[0].retry_after_seconds == 15.0
    assert emitted[0].correlation_id == "corr-429"


def test_parse_retry_after_supports_seconds_and_http_date():
    now = datetime(2026, 12, 17, 9, 0, 0, tzinfo=UTC)
    assert parse_retry_after("42", wall_now=now) == 42.0
    assert (
        parse_retry_after("Thu, 17 Dec 2026 09:00:30 GMT", wall_now=now)
        == 30.0
    )
    assert parse_retry_after("invalid", wall_now=now) is None
    assert parse_retry_after("-5", wall_now=now) is None
