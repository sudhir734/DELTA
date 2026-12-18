import asyncio
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import (
    CacheStatusSummary,
    ErrorResponse,
    ProviderHealthSummary,
    StatusResponse,
)
from core.runtime import DeltaRuntime
from database.connection import DatabaseError

router = APIRouter(tags=["Status"])


async def build_status_response(runtime: DeltaRuntime) -> StatusResponse:
    vt_provider = runtime.virustotal_provider
    diagnostics = await vt_provider.get_diagnostics()
    snapshot = await runtime.quota_manager.get_snapshot(vt_provider.provider_name)

    ttl = runtime.settings.virustotal_cache_ttl_seconds
    if ttl > 0 and runtime.cache_repository is not None:
        try:
            active_entries = await asyncio.to_thread(
                runtime.cache_repository.count_active_entries
            )
            db_ok = True
            cache_summary = CacheStatusSummary(
                enabled=True,
                ttl_seconds=ttl,
                status="available",
                active_entries=active_entries,
                hits=diagnostics.cache_hits,
                misses=diagnostics.cache_misses,
            )
        except DatabaseError:
            db_ok = False
            cache_summary = CacheStatusSummary(
                enabled=True,
                ttl_seconds=ttl,
                status="unavailable",
                active_entries=None,
                hits=diagnostics.cache_hits,
                misses=diagnostics.cache_misses,
            )
    else:
        try:
            db_ok = await asyncio.to_thread(runtime.database.ping)
        except DatabaseError:
            db_ok = False
        cache_summary = (
            CacheStatusSummary(
                enabled=False,
                ttl_seconds=0.0,
                status="disabled",
                active_entries=0,
                hits=diagnostics.cache_hits,
                misses=diagnostics.cache_misses,
            )
            if ttl <= 0
            else CacheStatusSummary(
                enabled=True,
                ttl_seconds=ttl,
                status="unavailable",
                active_entries=None,
                hits=diagnostics.cache_hits,
                misses=diagnostics.cache_misses,
            )
        )
    database_status = "available" if db_ok else "unavailable"

    vt_configured = diagnostics.configured
    rate_limited = snapshot.retry_after_seconds is not None or (
        snapshot.remaining is not None and snapshot.remaining <= 0
    )
    vt_available = (
        vt_configured and not diagnostics.unavailable and not rate_limited
    )
    if not vt_configured:
        operational_state = "not_configured"
    elif rate_limited:
        operational_state = "rate_limited"
    elif diagnostics.unavailable:
        operational_state = "unavailable"
    elif diagnostics.last_success_at is not None:
        operational_state = "verified_operational"
    else:
        operational_state = "configured_unverified"

    providers = [
        ProviderHealthSummary(
            provider_name=vt_provider.provider_name,
            configured=vt_configured,
            available=vt_available,
            operational_state=operational_state,
            used=snapshot.used,
            limit=(
                snapshot.limit
                if snapshot.limit is not None
                else snapshot.upstream_limit
            ),
            remaining=snapshot.remaining,
            retry_after_seconds=snapshot.retry_after_seconds,
            last_success_at=diagnostics.last_success_at,
            last_error_at=diagnostics.last_error_at,
            last_error_status=diagnostics.last_error_status,
            last_error_message=diagnostics.last_error_message,
            error_count=diagnostics.error_count,
            rate_limit_count=diagnostics.rate_limit_count,
        )
    ]

    overall = (
        "ok"
        if db_ok and all(provider.available for provider in providers)
        else "degraded"
    )
    return StatusResponse(
        status=overall,
        database=database_status,
        cache=cache_summary,
        providers=providers,
        timestamp=datetime.now(UTC),
    )


@router.get(
    "/status",
    response_model=StatusResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
    },
    summary="Authenticated subsystem status",
    description=(
        "Reports database connectivity, provider availability and quota usage, "
        "and cache status without exposing credentials."
    ),
)
async def get_status(
    _identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> StatusResponse:
    return await build_status_response(runtime)
