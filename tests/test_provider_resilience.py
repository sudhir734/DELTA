import asyncio
from datetime import UTC, datetime, timedelta

import httpx

from bot.virustotal import ProviderHttpResponse, VirusTotalClient
from core.models import ProviderResult, ProviderStatus
from core.provider_manager import ManagedProvider, ProviderPolicy
from core.quota import ProviderQuotaConfig, ProviderQuotaManager
from database.cache_repository import ProviderCacheRepository
from database.connection import Database
from integrations.n8n_client import N8nClient


class FakeClock:
    def __init__(self) -> None:
        self.monotonic_now = 100.0
        self.wall_now = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)

    def monotonic(self) -> float:
        return self.monotonic_now

    def wall(self) -> datetime:
        return self.wall_now

    def advance(self, seconds: float) -> None:
        self.monotonic_now += seconds
        self.wall_now += timedelta(seconds=seconds)


def _ok_payload():
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 1,
                    "suspicious": 0,
                    "harmless": 10,
                    "undetected": 2,
                }
            }
        }
    }


def test_retry_after_and_exponential_backoff_bounds(tmp_path):
    clock = FakeClock()
    sleeps = []
    attempts = 0

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        clock.advance(delay)

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503, request=request)
        if attempts == 2:
            return httpx.Response(
                429, headers={"Retry-After": "3"}, request=request
            )
        return httpx.Response(200, json=_ok_payload(), request=request)

    quota = ProviderQuotaManager(
        clock=clock.monotonic,
        wall_clock=clock.wall,
    )
    provider = ManagedProvider(
        VirusTotalClient("test-key", transport=httpx.MockTransport(handler)),
        policy=ProviderPolicy(
            cache_ttl_seconds=0,
            max_retries=3,
            retry_base_delay_seconds=1.0,
            retry_max_delay_seconds=5.0,
        ),
        quota_manager=quota,
        sleep=fake_sleep,
        jitter=lambda _low, high: high,
        wall_clock=clock.wall,
    )

    result = asyncio.run(provider.get_report("domain", "example.com"))

    assert result.provider_status == ProviderStatus.SUCCESS
    assert attempts == 3
    assert sleeps == [1.0, 3.0]


def test_bounded_retries_stop_on_transient_errors_and_never_retry_auth_errors():
    sleeps = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    timeout_attempts = 0

    async def timeout_handler(request: httpx.Request) -> httpx.Response:
        nonlocal timeout_attempts
        timeout_attempts += 1
        raise httpx.ReadTimeout("timed out", request=request)

    timeout_provider = ManagedProvider(
        VirusTotalClient("test-key", transport=httpx.MockTransport(timeout_handler)),
        policy=ProviderPolicy(
            cache_ttl_seconds=0,
            max_retries=2,
            retry_base_delay_seconds=1.0,
            retry_max_delay_seconds=2.5,
        ),
        sleep=fake_sleep,
        jitter=lambda _low, high: high,
    )
    timeout_result = asyncio.run(
        timeout_provider.get_report("domain", "example.com")
    )
    assert timeout_result.provider_status == ProviderStatus.TIMEOUT
    assert timeout_attempts == 3
    assert sleeps == [1.0, 2.0]

    auth_attempts = 0

    async def auth_handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_attempts
        auth_attempts += 1
        return httpx.Response(401, request=request)

    auth_provider = ManagedProvider(
        VirusTotalClient("bad-key", transport=httpx.MockTransport(auth_handler)),
        policy=ProviderPolicy(cache_ttl_seconds=0, max_retries=3),
        sleep=fake_sleep,
    )
    auth_result = asyncio.run(auth_provider.get_report("domain", "example.com"))
    assert auth_result.provider_status == ProviderStatus.UNAUTHORIZED
    assert auth_attempts == 1


def test_non_idempotent_requests_are_not_retried():
    calls = 0

    class NonIdempotentProvider:
        provider_name = "Submitter"

        async def fetch_report(self, target_type, target):
            nonlocal calls
            calls += 1
            return ProviderHttpResponse(
                result=ProviderResult(
                    provider_name=self.provider_name,
                    target=target,
                    target_type=target_type,
                    provider_status=ProviderStatus.ERROR,
                    error_message="Transient failure",
                ),
                status_code=503,
                retryable=True,
                is_idempotent=False,
            )

        async def get_report(self, target_type, target):
            return (await self.fetch_report(target_type, target)).result

    sleeps = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    provider = ManagedProvider(
        NonIdempotentProvider(),
        policy=ProviderPolicy(cache_ttl_seconds=0, max_retries=3),
        sleep=fake_sleep,
    )
    result = asyncio.run(provider.get_report("url", "https://example.com"))
    assert result.provider_status == ProviderStatus.ERROR
    assert calls == 1
    assert sleeps == []


def test_concurrent_duplicate_requests_coalesce_and_respect_concurrency_limit(
    tmp_path,
):
    cache_repo = ProviderCacheRepository(Database(tmp_path / "cache.sqlite3"))
    cache_repo.initialize()

    in_flight = 0
    max_seen = 0
    http_calls = []

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, max_seen
        in_flight += 1
        max_seen = max(max_seen, in_flight)
        http_calls.append(request.url.path)
        await asyncio.sleep(0.02)
        in_flight -= 1
        return httpx.Response(200, json=_ok_payload(), request=request)

    provider = ManagedProvider(
        VirusTotalClient("test-key", transport=httpx.MockTransport(handler)),
        policy=ProviderPolicy(
            cache_ttl_seconds=300, max_concurrency=2, max_retries=0
        ),
        cache_repository=cache_repo,
    )

    async def run():
        same_target = await asyncio.gather(
            *(provider.get_report("domain", "example.com") for _ in range(5))
        )
        distinct_targets = await asyncio.gather(
            provider.get_report("domain", "one.example"),
            provider.get_report("domain", "two.example"),
            provider.get_report("domain", "three.example"),
            provider.get_report("domain", "four.example"),
        )
        cached_hit = await provider.get_report("domain", "example.com")
        return same_target, distinct_targets, cached_hit

    same_target, distinct_targets, cached_hit = asyncio.run(run())

    assert all(r.provider_status == ProviderStatus.SUCCESS for r in same_target)
    assert all(
        r.provider_status == ProviderStatus.SUCCESS for r in distinct_targets
    )
    assert cached_hit.provider_status == ProviderStatus.SUCCESS
    assert max_seen <= 2
    assert len(http_calls) == 5  # 1 for example.com + 4 for distinct domains


def test_provider_specific_ttl_expires_independently(tmp_path):
    clock = FakeClock()
    cache_repo = ProviderCacheRepository(Database(tmp_path / "cache.sqlite3"))
    cache_repo.initialize()

    class StubProvider:
        def __init__(self, name: str) -> None:
            self.provider_name = name
            self.calls = 0

        async def get_report(self, target_type, target):
            self.calls += 1
            return ProviderResult(
                provider_name=self.provider_name,
                target=target,
                target_type=target_type,
                provider_status=ProviderStatus.SUCCESS,
                malicious=0,
                suspicious=0,
            )

    raw_short = StubProvider("ShortTTL")
    raw_long = StubProvider("LongTTL")
    short_provider = ManagedProvider(
        raw_short,
        policy=ProviderPolicy(cache_ttl_seconds=30),
        cache_repository=cache_repo,
        wall_clock=clock.wall,
    )
    long_provider = ManagedProvider(
        raw_long,
        policy=ProviderPolicy(cache_ttl_seconds=300),
        cache_repository=cache_repo,
        wall_clock=clock.wall,
    )

    asyncio.run(short_provider.get_report("domain", "example.com"))
    asyncio.run(long_provider.get_report("domain", "example.com"))
    clock.advance(60.0)
    asyncio.run(short_provider.get_report("domain", "example.com"))
    asyncio.run(long_provider.get_report("domain", "example.com"))

    assert raw_short.calls == 2
    assert raw_long.calls == 1


def test_provider_failure_and_recovery_events_and_webhook_failure_isolation():
    events = []
    should_fail = True

    async def vt_handler(request: httpx.Request) -> httpx.Response:
        if should_fail:
            return httpx.Response(503, request=request)
        return httpx.Response(200, json=_ok_payload(), request=request)

    def broken_n8n_handler(request: httpx.Request) -> httpx.Response:
        events.append(request)
        raise httpx.ConnectError("n8n is offline", request=request)

    n8n_client = N8nClient(
        "https://n8n.example.test/webhook/delta/scan-event",
        "secret",
        transport=httpx.MockTransport(broken_n8n_handler),
    )

    captured_types = []

    async def forward_event(event):
        captured_types.append(event.event_type)
        return await n8n_client.send_provider_event(event)

    quota = ProviderQuotaManager(
        {"VirusTotal": ProviderQuotaConfig(limit=10, window_seconds=60.0)},
        event_callback=forward_event,
    )
    provider = ManagedProvider(
        VirusTotalClient("test-key", transport=httpx.MockTransport(vt_handler)),
        policy=ProviderPolicy(cache_ttl_seconds=0, max_retries=0),
        quota_manager=quota,
        event_callback=forward_event,
    )

    failed_one = asyncio.run(provider.get_report("domain", "example.com"))
    failed_two = asyncio.run(provider.get_report("domain", "example.com"))
    should_fail = False
    recovered = asyncio.run(provider.get_report("domain", "example.com"))
    normal_ok = asyncio.run(provider.get_report("domain", "other.example"))

    assert failed_one.provider_status == ProviderStatus.ERROR
    assert failed_two.provider_status == ProviderStatus.ERROR
    assert recovered.provider_status == ProviderStatus.SUCCESS
    assert normal_ok.provider_status == ProviderStatus.SUCCESS
    assert captured_types == ["provider_unavailable", "provider_recovered"]
    assert len(events) == 2
