import asyncio
import logging
import math
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from uuid import uuid4

from core.models import ProviderHealthEvent

logger = logging.getLogger(__name__)

EventCallback = Callable[[ProviderHealthEvent], Awaitable[bool | None]]


@dataclass(frozen=True)
class ProviderQuotaConfig:
    """Configurable per-provider quota limits and warning threshold."""

    limit: int | None = None
    window_seconds: float = 60.0
    warning_ratio: float = 0.8

    def __post_init__(self) -> None:
        if self.limit is not None and self.limit < 1:
            raise ValueError("Provider quota limit must be a positive integer.")
        if not math.isfinite(self.window_seconds) or self.window_seconds <= 0:
            raise ValueError("Provider quota window must be a positive number.")
        if not math.isfinite(self.warning_ratio) or not 0 < self.warning_ratio <= 1.0:
            raise ValueError("Provider quota warning_ratio must be in (0, 1].")


@dataclass(frozen=True)
class QuotaSnapshot:
    provider_name: str
    used: int
    limit: int | None
    remaining: int | None
    upstream_limit: int | None
    upstream_remaining: int | None
    retry_after_seconds: float | None


@dataclass(frozen=True)
class QuotaAcquisition:
    allowed: bool
    provider_name: str
    used: int
    limit: int | None
    remaining: int | None
    retry_after_seconds: float | None = None
    reason: str | None = None
    events: tuple[ProviderHealthEvent, ...] = ()


class _ProviderQuotaState:
    def __init__(self, display_name: str, config: ProviderQuotaConfig) -> None:
        self.display_name = display_name
        self.config = config
        self.lock = asyncio.Lock()
        self.timestamps: deque[float] = deque()
        self.blocked_until: float | None = None
        self.upstream_limit: int | None = None
        self.upstream_remaining: int | None = None
        self.warning_notified = False
        self.exhausted_notified = False
        self.upstream_warning_notified = False
        self.upstream_exhausted_notified = False


def parse_retry_after(
    raw_value: str | None,
    *,
    wall_now: datetime | None = None,
) -> float | None:
    """Parse an HTTP Retry-After header (seconds or HTTP-date) safely."""
    if not raw_value:
        return None
    text = raw_value.strip()
    if not text:
        return None
    try:
        seconds = float(text)
    except ValueError:
        seconds = None

    if seconds is not None:
        if not math.isfinite(seconds) or seconds < 0:
            return None
        return seconds

    try:
        target_time = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if target_time.tzinfo is None:
        target_time = target_time.replace(tzinfo=UTC)
    current = wall_now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    return max(0.0, (target_time.astimezone(UTC) - current).total_seconds())


def _first_nonnegative_int(
    headers: Mapping[str, str], names: tuple[str, ...]
) -> int | None:
    lowered = {k.lower(): v for k, v in headers.items()}
    for name in names:
        raw = lowered.get(name)
        if raw is None:
            continue
        try:
            value = int(raw.strip())
        except ValueError:
            continue
        if value >= 0:
            return value
    return None


class ProviderQuotaManager:
    """Central per-provider quota tracker, reservation guard, and header monitor."""

    def __init__(
        self,
        configs: Mapping[str, ProviderQuotaConfig] | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        event_callback: EventCallback | None = None,
    ) -> None:
        self._configs: dict[str, ProviderQuotaConfig] = {}
        self._display_names: dict[str, str] = {}
        if configs:
            for name, cfg in configs.items():
                key = name.casefold()
                self._configs[key] = cfg
                self._display_names[key] = name
        self._clock = clock
        self._wall_clock = wall_clock
        self._event_callback = event_callback
        self._states: dict[str, _ProviderQuotaState] = {}

    def _state_for(self, provider_name: str) -> _ProviderQuotaState:
        key = provider_name.casefold()
        state = self._states.get(key)
        if state is None:
            config = self._configs.get(key, ProviderQuotaConfig())
            display = self._display_names.get(key, provider_name)
            state = _ProviderQuotaState(display, config)
            self._states[key] = state
        return state

    @staticmethod
    def _prune_window(state: _ProviderQuotaState, now: float) -> None:
        cutoff = now - state.config.window_seconds
        while state.timestamps and state.timestamps[0] <= cutoff:
            state.timestamps.popleft()
        if state.config.limit is not None:
            used = len(state.timestamps)
            warning_count = math.ceil(
                state.config.limit * state.config.warning_ratio
            )
            if used < warning_count:
                state.warning_notified = False
            if used < state.config.limit:
                state.exhausted_notified = False

    def _build_event(
        self,
        *,
        event_type: str,
        provider_name: str,
        used: int | None,
        limit: int | None,
        remaining: int | None,
        retry_after_seconds: float | None,
        correlation_id: str,
        diagnostic_message: str,
    ) -> ProviderHealthEvent:
        return ProviderHealthEvent(
            event_type=event_type,  # type: ignore[arg-type]
            provider_name=provider_name,
            occurred_at=self._wall_clock(),
            used=used,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after_seconds,
            correlation_id=correlation_id,
            diagnostic_message=diagnostic_message,
        )

    async def _emit_events(self, events: list[ProviderHealthEvent]) -> None:
        if not self._event_callback or not events:
            return
        for event in events:
            try:
                await self._event_callback(event)
            except Exception as exc:  # noqa: BLE001 - webhook errors must not fail scans
                logger.warning(
                    "Provider monitoring callback failed (%s).",
                    type(exc).__name__,
                )

    async def acquire(
        self,
        provider_name: str,
        *,
        correlation_id: str | None = None,
    ) -> QuotaAcquisition:
        """Atomically check cooldown and reserve a provider request slot if allowed."""
        corr_id = correlation_id or str(uuid4())
        state = self._state_for(provider_name)
        events: list[ProviderHealthEvent] = []

        async with state.lock:
            now = self._clock()
            self._prune_window(state, now)
            used = len(state.timestamps)
            limit = state.config.limit

            if state.blocked_until is not None:
                if now < state.blocked_until:
                    retry_after = round(max(0.0, state.blocked_until - now), 3)
                    remaining = (
                        max(0, limit - used)
                        if limit is not None
                        else state.upstream_remaining
                    )
                    return QuotaAcquisition(
                        allowed=False,
                        provider_name=state.display_name,
                        used=used,
                        limit=limit if limit is not None else state.upstream_limit,
                        remaining=remaining,
                        retry_after_seconds=retry_after,
                        reason=(
                            f"{state.display_name} is in a rate-limit cooldown "
                            "period."
                        ),
                    )
                state.blocked_until = None

            if limit is not None and used >= limit:
                retry_after = round(
                    max(0.0, state.timestamps[0] + state.config.window_seconds - now),
                    3,
                )
                if not state.exhausted_notified:
                    state.exhausted_notified = True
                    events.append(
                        self._build_event(
                            event_type="quota_exhausted",
                            provider_name=state.display_name,
                            used=used,
                            limit=limit,
                            remaining=0,
                            retry_after_seconds=retry_after,
                            correlation_id=corr_id,
                            diagnostic_message=(
                                f"Local quota exhausted for {state.display_name} "
                                f"({used}/{limit})."
                            ),
                        )
                    )
                result = QuotaAcquisition(
                    allowed=False,
                    provider_name=state.display_name,
                    used=used,
                    limit=limit,
                    remaining=0,
                    retry_after_seconds=retry_after,
                    reason=(
                        f"Local {state.display_name} quota exhausted; "
                        "try again later."
                    ),
                    events=tuple(events),
                )
            else:
                state.timestamps.append(now)
                new_used = len(state.timestamps)
                if limit is not None:
                    remaining = max(0, limit - new_used)
                    warning_count = math.ceil(limit * state.config.warning_ratio)
                    if (
                        new_used >= warning_count
                        and new_used < limit
                        and not state.warning_notified
                    ):
                        state.warning_notified = True
                        events.append(
                            self._build_event(
                                event_type="quota_warning",
                                provider_name=state.display_name,
                                used=new_used,
                                limit=limit,
                                remaining=remaining,
                                retry_after_seconds=None,
                                correlation_id=corr_id,
                                diagnostic_message=(
                                    f"Quota warning for {state.display_name}: "
                                    f"{new_used}/{limit} requests used."
                                ),
                            )
                        )
                    elif new_used >= limit and not state.exhausted_notified:
                        state.exhausted_notified = True
                        retry_after = round(
                            max(
                                0.0,
                                state.timestamps[0]
                                + state.config.window_seconds
                                - now,
                            ),
                            3,
                        )
                        events.append(
                            self._build_event(
                                event_type="quota_exhausted",
                                provider_name=state.display_name,
                                used=new_used,
                                limit=limit,
                                remaining=0,
                                retry_after_seconds=retry_after,
                                correlation_id=corr_id,
                                diagnostic_message=(
                                    f"Local quota reached for {state.display_name} "
                                    f"({new_used}/{limit})."
                                ),
                            )
                        )
                    effective_limit = limit
                else:
                    effective_limit = state.upstream_limit
                    remaining = state.upstream_remaining

                result = QuotaAcquisition(
                    allowed=True,
                    provider_name=state.display_name,
                    used=new_used,
                    limit=effective_limit,
                    remaining=remaining,
                    events=tuple(events),
                )

        await self._emit_events(events)
        return result

    async def record_upstream_response(
        self,
        provider_name: str,
        *,
        status_code: int | None,
        headers: Mapping[str, str] | None = None,
        correlation_id: str | None = None,
    ) -> tuple[float | None, tuple[ProviderHealthEvent, ...]]:
        """Update provider quota state from HTTP status and rate-limit headers."""
        corr_id = correlation_id or str(uuid4())
        state = self._state_for(provider_name)
        header_map = headers or {}
        lowered = {k.lower(): v for k, v in header_map.items()}
        events: list[ProviderHealthEvent] = []

        retry_after = parse_retry_after(
            lowered.get("retry-after"),
            wall_now=self._wall_clock(),
        )
        upstream_limit = _first_nonnegative_int(
            header_map,
            ("x-ratelimit-limit", "ratelimit-limit", "x-quota-limit"),
        )
        upstream_remaining = _first_nonnegative_int(
            header_map,
            (
                "x-ratelimit-remaining",
                "ratelimit-remaining",
                "x-quota-remaining",
            ),
        )

        async with state.lock:
            now = self._clock()
            self._prune_window(state, now)
            used = len(state.timestamps)

            if upstream_limit is not None:
                state.upstream_limit = upstream_limit
            if upstream_remaining is not None:
                state.upstream_remaining = upstream_remaining
                if upstream_remaining > 0:
                    state.upstream_exhausted_notified = False
                    if (
                        state.upstream_limit
                        and (state.upstream_limit - upstream_remaining)
                        / state.upstream_limit
                        < state.config.warning_ratio
                    ):
                        state.upstream_warning_notified = False

            if status_code == 429:
                if retry_after is not None and retry_after > 0:
                    state.blocked_until = max(
                        state.blocked_until or 0.0,
                        now + retry_after,
                    )
                if upstream_remaining is None:
                    state.upstream_remaining = 0

                effective_limit = (
                    state.config.limit
                    if state.config.limit is not None
                    else state.upstream_limit
                )
                effective_remaining = (
                    state.upstream_remaining
                    if state.upstream_remaining is not None
                    else 0
                )
                events.append(
                    self._build_event(
                        event_type="provider_rate_limited",
                        provider_name=state.display_name,
                        used=used,
                        limit=effective_limit,
                        remaining=effective_remaining,
                        retry_after_seconds=retry_after,
                        correlation_id=corr_id,
                        diagnostic_message=(
                            f"{state.display_name} returned HTTP 429 rate limit."
                        ),
                    )
                )
            elif (
                state.upstream_remaining is not None
                and state.upstream_remaining == 0
                and not state.upstream_exhausted_notified
            ):
                state.upstream_exhausted_notified = True
                events.append(
                    self._build_event(
                        event_type="quota_exhausted",
                        provider_name=state.display_name,
                        used=used,
                        limit=state.upstream_limit,
                        remaining=0,
                        retry_after_seconds=retry_after,
                        correlation_id=corr_id,
                        diagnostic_message=(
                            f"Upstream {state.display_name} remaining quota "
                            "reached 0."
                        ),
                    )
                )
            elif (
                state.upstream_limit
                and state.upstream_remaining is not None
                and state.upstream_remaining > 0
                and (state.upstream_limit - state.upstream_remaining)
                / state.upstream_limit
                >= state.config.warning_ratio
                and not state.upstream_warning_notified
            ):
                state.upstream_warning_notified = True
                events.append(
                    self._build_event(
                        event_type="quota_warning",
                        provider_name=state.display_name,
                        used=used,
                        limit=state.upstream_limit,
                        remaining=state.upstream_remaining,
                        retry_after_seconds=None,
                        correlation_id=corr_id,
                        diagnostic_message=(
                            f"Upstream {state.display_name} quota warning: "
                            f"{state.upstream_remaining}/{state.upstream_limit} "
                            "remaining."
                        ),
                    )
                )

        await self._emit_events(events)
        return retry_after, tuple(events)

    async def get_snapshot(self, provider_name: str) -> QuotaSnapshot:
        state = self._state_for(provider_name)
        async with state.lock:
            now = self._clock()
            self._prune_window(state, now)
            used = len(state.timestamps)
            limit = state.config.limit
            remaining = (
                max(0, limit - used)
                if limit is not None
                else state.upstream_remaining
            )
            retry_after = (
                round(max(0.0, state.blocked_until - now), 3)
                if state.blocked_until is not None and now < state.blocked_until
                else None
            )
            return QuotaSnapshot(
                provider_name=state.display_name,
                used=used,
                limit=limit,
                remaining=remaining,
                upstream_limit=state.upstream_limit,
                upstream_remaining=state.upstream_remaining,
                retry_after_seconds=retry_after,
            )
