import asyncio
import logging
import math
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import uuid4

from bot.virustotal import ProviderHttpResponse
from core.models import (
    ProviderHealthEvent,
    ProviderResult,
    ProviderStatus,
    TargetType,
)
from core.quota import ProviderQuotaManager, parse_retry_after
from database.cache_repository import (
    CACHEABLE_STATUSES,
    ProviderCacheRepository,
    normalize_cache_target,
)
from database.connection import DatabaseError

logger = logging.getLogger(__name__)

EventCallback = Callable[[ProviderHealthEvent], Awaitable[bool | None]]
_HEALTHY_UPSTREAM_STATUSES = frozenset({
    ProviderStatus.SUCCESS,
    ProviderStatus.NOT_FOUND,
})
_UNAVAILABLE_STATUSES = frozenset({
    ProviderStatus.TIMEOUT,
    ProviderStatus.ERROR,
    ProviderStatus.UNAUTHORIZED,
    ProviderStatus.FORBIDDEN,
})
_RETRYABLE_STATUSES = frozenset({
    ProviderStatus.TIMEOUT,
    ProviderStatus.ERROR,
    ProviderStatus.RATE_LIMITED,
})


class RawAnalysisProvider(Protocol):
    provider_name: str

    async def get_report(
        self, target_type: TargetType, target: str
    ) -> ProviderResult: ...


@dataclass(frozen=True)
class ProviderDiagnostics:
    provider_name: str
    configured: bool
    unavailable: bool
    last_success_at: datetime | None
    last_error_at: datetime | None
    last_error_status: str | None
    last_error_message: str | None
    error_count: int
    rate_limit_count: int
    cache_hits: int
    cache_misses: int


@dataclass(frozen=True)
class ProviderPolicy:
    """Per-provider caching, concurrency, retry, and health settings."""

    cache_ttl_seconds: float = 3600.0
    max_concurrency: int = 3
    max_retries: int = 2
    retry_base_delay_seconds: float = 1.0
    retry_max_delay_seconds: float = 10.0
    unavailable_failure_threshold: int = 1

    def __post_init__(self) -> None:
        if not math.isfinite(self.cache_ttl_seconds) or self.cache_ttl_seconds < 0:
            raise ValueError("cache_ttl_seconds must be a non-negative number.")
        if self.max_concurrency < 1:
            raise ValueError("max_concurrency must be a positive integer.")
        if self.max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer.")
        if (
            not math.isfinite(self.retry_base_delay_seconds)
            or self.retry_base_delay_seconds <= 0
        ):
            raise ValueError("retry_base_delay_seconds must be positive.")
        if (
            not math.isfinite(self.retry_max_delay_seconds)
            or self.retry_max_delay_seconds < self.retry_base_delay_seconds
        ):
            raise ValueError(
                "retry_max_delay_seconds must be >= retry_base_delay_seconds."
            )
        if self.unavailable_failure_threshold < 1:
            raise ValueError("unavailable_failure_threshold must be >= 1.")


class ManagedProvider:
    """Wraps a provider with caching, deduplication, quota, concurrency, and retries."""

    def __init__(
        self,
        provider: RawAnalysisProvider,
        *,
        policy: ProviderPolicy | None = None,
        quota_manager: ProviderQuotaManager | None = None,
        cache_repository: ProviderCacheRepository | None = None,
        event_callback: EventCallback | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        jitter: Callable[[float, float], float] = random.uniform,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._provider = provider
        self.provider_name = provider.provider_name
        self._policy = policy or ProviderPolicy()
        self._quota_manager = quota_manager
        self._cache_repository = cache_repository
        self._event_callback = event_callback
        self._sleep = sleep
        self._jitter = jitter
        self._wall_clock = wall_clock
        self._semaphore = asyncio.Semaphore(self._policy.max_concurrency)
        self._inflight: dict[
            tuple[str, TargetType, str], asyncio.Future[ProviderResult]
        ] = {}
        self._health_lock = asyncio.Lock()
        self._consecutive_failures = 0
        self._unavailable = False
        self._last_success_at: datetime | None = None
        self._last_error_at: datetime | None = None
        self._last_error_status: str | None = None
        self._last_error_message: str | None = None
        self._error_count = 0
        self._rate_limit_count = 0
        self._cache_hits = 0
        self._cache_misses = 0

    @property
    def is_unavailable(self) -> bool:
        return self._unavailable

    @property
    def is_configured(self) -> bool:
        return bool(getattr(self._provider, "is_configured", True))

    async def get_diagnostics(self) -> ProviderDiagnostics:
        async with self._health_lock:
            return ProviderDiagnostics(
                provider_name=self.provider_name,
                configured=self.is_configured,
                unavailable=self._unavailable,
                last_success_at=self._last_success_at,
                last_error_at=self._last_error_at,
                last_error_status=self._last_error_status,
                last_error_message=self._last_error_message,
                error_count=self._error_count,
                rate_limit_count=self._rate_limit_count,
                cache_hits=self._cache_hits,
                cache_misses=self._cache_misses,
            )

    async def get_report(
        self, target_type: TargetType, target: str
    ) -> ProviderResult:
        cache_key = (
            self.provider_name.casefold(),
            target_type,
            normalize_cache_target(target_type, target),
        )
        existing = self._inflight.get(cache_key)
        if existing is not None:
            result = await asyncio.shield(existing)
            return result.model_copy(update={"target": target})

        loop = asyncio.get_running_loop()
        future: asyncio.Future[ProviderResult] = loop.create_future()
        self._inflight[cache_key] = future
        try:
            result = await self._execute_with_cache(target_type, target)
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc)
                # Retrieve exception so Python does not warn if no waiter exists.
                future.exception()
            raise
        else:
            if not future.done():
                future.set_result(result)
            return result
        finally:
            if self._inflight.get(cache_key) is future:
                del self._inflight[cache_key]

    async def _execute_with_cache(
        self, target_type: TargetType, target: str
    ) -> ProviderResult:
        cached = await self._read_cache(target_type, target)
        if cached is not None:
            async with self._health_lock:
                self._cache_hits += 1
            return cached

        async with self._health_lock:
            self._cache_misses += 1

        correlation_id = str(uuid4())
        http_response, made_upstream_call = await self._execute_with_retries(
            target_type, target, correlation_id=correlation_id
        )
        result = http_response.result

        if made_upstream_call:
            await self._update_health_state(
                result, correlation_id=correlation_id
            )
            await self._write_cache(target_type, target, result)
        elif result.provider_status == ProviderStatus.RATE_LIMITED:
            async with self._health_lock:
                self._rate_limit_count += 1
                self._last_error_at = self._wall_clock()
                self._last_error_status = result.provider_status.value
                self._last_error_message = (
                    result.error_message or "Local provider quota exhausted."
                )

        return result

    async def _read_cache(
        self, target_type: TargetType, target: str
    ) -> ProviderResult | None:
        if (
            self._cache_repository is None
            or self._policy.cache_ttl_seconds <= 0
        ):
            return None
        try:
            return await asyncio.to_thread(
                self._cache_repository.get,
                self.provider_name,
                target_type,
                target,
                now=self._wall_clock(),
            )
        except DatabaseError as exc:
            logger.warning(
                "Provider cache read failed for %s (%s).",
                self.provider_name,
                type(exc).__name__,
            )
            return None

    async def _write_cache(
        self, target_type: TargetType, target: str, result: ProviderResult
    ) -> None:
        if (
            self._cache_repository is None
            or self._policy.cache_ttl_seconds <= 0
            or result.provider_status not in CACHEABLE_STATUSES
        ):
            return
        try:
            await asyncio.to_thread(
                self._cache_repository.set,
                self.provider_name,
                target_type,
                target,
                result,
                ttl_seconds=self._policy.cache_ttl_seconds,
                now=self._wall_clock(),
            )
        except DatabaseError as exc:
            logger.warning(
                "Provider cache write failed for %s (%s).",
                self.provider_name,
                type(exc).__name__,
            )

    async def _call_provider_once(
        self, target_type: TargetType, target: str
    ) -> ProviderHttpResponse:
        async with self._semaphore:
            fetch = getattr(self._provider, "fetch_report", None)
            if callable(fetch):
                return await fetch(target_type, target)
            result = await self._provider.get_report(target_type, target)
            return ProviderHttpResponse(
                result=result,
                retryable=result.provider_status in _RETRYABLE_STATUSES,
            )

    def _compute_backoff(
        self, attempt: int, retry_after: float | None
    ) -> float:
        exp_delay = min(
            self._policy.retry_max_delay_seconds,
            self._policy.retry_base_delay_seconds * (2**attempt),
        )
        half = exp_delay * 0.5
        jittered = half + self._jitter(0.0, exp_delay - half)
        if retry_after is not None and retry_after > 0:
            return max(
                jittered,
                min(retry_after, self._policy.retry_max_delay_seconds),
            )
        return jittered

    def _should_retry(
        self,
        response: ProviderHttpResponse,
        attempt: int,
        retry_after: float | None,
    ) -> bool:
        if attempt >= self._policy.max_retries:
            return False
        if not response.is_idempotent or not response.retryable:
            return False
        status = response.result.provider_status
        if status not in _RETRYABLE_STATUSES:
            return False
        if status == ProviderStatus.RATE_LIMITED:
            if retry_after is None:
                return False
            if retry_after > self._policy.retry_max_delay_seconds:
                return False
        return True

    async def _execute_with_retries(
        self,
        target_type: TargetType,
        target: str,
        *,
        correlation_id: str,
    ) -> tuple[ProviderHttpResponse, bool]:
        attempt = 0
        made_upstream_call = False
        while True:
            if self._quota_manager is not None:
                acquisition = await self._quota_manager.acquire(
                    self.provider_name,
                    correlation_id=correlation_id,
                )
                if not acquisition.allowed:
                    return (
                        ProviderHttpResponse(
                            result=ProviderResult(
                                provider_name=self.provider_name,
                                target=target,
                                target_type=target_type,
                                provider_status=ProviderStatus.RATE_LIMITED,
                                error_message=(
                                    acquisition.reason
                                    or f"{self.provider_name} quota exhausted."
                                ),
                            ),
                            retryable=False,
                        ),
                        made_upstream_call,
                    )

            made_upstream_call = True
            response = await self._call_provider_once(target_type, target)

            retry_after: float | None = None
            if (
                self._quota_manager is not None
                and response.status_code is not None
            ):
                retry_after, _ = await self._quota_manager.record_upstream_response(
                    self.provider_name,
                    status_code=response.status_code,
                    headers=response.headers,
                    correlation_id=correlation_id,
                )
            elif response.headers:
                lowered = {k.lower(): v for k, v in response.headers.items()}
                retry_after = parse_retry_after(
                    lowered.get("retry-after"),
                    wall_now=self._wall_clock(),
                )

            if not self._should_retry(response, attempt, retry_after):
                return response, made_upstream_call

            delay = self._compute_backoff(attempt, retry_after)
            attempt += 1
            await self._sleep(delay)

    async def _update_health_state(
        self,
        result: ProviderResult,
        *,
        correlation_id: str,
    ) -> None:
        status = result.provider_status
        event: ProviderHealthEvent | None = None
        now = self._wall_clock()
        async with self._health_lock:
            if status in _HEALTHY_UPSTREAM_STATUSES:
                was_unavailable = self._unavailable
                self._consecutive_failures = 0
                self._unavailable = False
                self._last_success_at = now
                if was_unavailable:
                    event = await self._build_health_event(
                        event_type="provider_recovered",
                        correlation_id=correlation_id,
                        diagnostic_message=(
                            f"{self.provider_name} recovered and is responding."
                        ),
                    )
            elif status == ProviderStatus.RATE_LIMITED:
                self._rate_limit_count += 1
                self._last_error_at = now
                self._last_error_status = status.value
                self._last_error_message = (
                    result.error_message or "Provider rate limit exceeded."
                )
            elif status in _UNAVAILABLE_STATUSES:
                self._error_count += 1
                self._last_error_at = now
                self._last_error_status = status.value
                self._last_error_message = (
                    result.error_message or f"Provider status {status.value}."
                )
                self._consecutive_failures += 1
                if (
                    self._consecutive_failures
                    >= self._policy.unavailable_failure_threshold
                    and not self._unavailable
                ):
                    self._unavailable = True
                    event = await self._build_health_event(
                        event_type="provider_unavailable",
                        correlation_id=correlation_id,
                        diagnostic_message=(
                            f"{self.provider_name} unavailable "
                            f"(status: {status.value})."
                        ),
                    )

        if event is not None:
            await self._emit_event(event)

    async def _build_health_event(
        self,
        *,
        event_type: Any,
        correlation_id: str,
        diagnostic_message: str,
    ) -> ProviderHealthEvent:
        used: int | None = None
        limit: int | None = None
        remaining: int | None = None
        retry_after: float | None = None
        if self._quota_manager is not None:
            snapshot = await self._quota_manager.get_snapshot(self.provider_name)
            used = snapshot.used
            limit = (
                snapshot.limit
                if snapshot.limit is not None
                else snapshot.upstream_limit
            )
            remaining = snapshot.remaining
            retry_after = snapshot.retry_after_seconds

        return ProviderHealthEvent(
            event_type=event_type,
            provider_name=self.provider_name,
            occurred_at=self._wall_clock(),
            used=used,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after,
            correlation_id=correlation_id,
            diagnostic_message=diagnostic_message,
        )

    async def _emit_event(self, event: ProviderHealthEvent) -> None:
        if self._event_callback is None:
            return
        try:
            await self._event_callback(event)
        except Exception as exc:  # noqa: BLE001 - webhook errors must not fail scans
            logger.warning(
                "Provider health notification failed (%s).",
                type(exc).__name__,
            )
