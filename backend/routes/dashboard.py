import asyncio
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.routes.history import _to_history_item
from backend.routes.status import build_status_response
from backend.schemas import (
    DailyTrendPoint,
    DashboardOverviewResponse,
    ErrorResponse,
)
from core.models import RiskCategory
from core.runtime import DeltaRuntime
from database.connection import DatabaseError

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get(
    "/overview",
    response_model=DashboardOverviewResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        503: {"model": ErrorResponse, "description": "Scan history unavailable."},
    },
    summary="Authenticated SOC dashboard overview metrics",
    description=(
        "Computes real risk distribution, daily scan trends, recent activity, "
        "and service status strictly from the authenticated API identity's scans."
    ),
)
async def get_dashboard_overview(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    days: Annotated[int, Query(ge=1, le=90)] = 14,
) -> DashboardOverviewResponse:
    if runtime.scan_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is unavailable.",
        )

    now = datetime.now(UTC)
    today = now.date()
    start_day = today - timedelta(days=days - 1)
    window_start = datetime.combine(start_day, datetime.min.time(), tzinfo=UTC)

    try:
        (
            distribution,
            total_scans,
            trend_points,
            recent_records,
        ) = await asyncio.to_thread(
            runtime.scan_repository.get_api_dashboard_aggregates,
            identity.identity_id,
            window_start=window_start,
            window_end=now,
            recent_limit=10,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is temporarily unavailable.",
        ) from exc

    buckets: dict[str, dict[str, int]] = {}
    for offset in range(days):
        day_str = (start_day + timedelta(days=offset)).isoformat()
        buckets[day_str] = {
            "total": 0,
            "safe": 0,
            "suspicious": 0,
            "malicious": 0,
            "unknown": 0,
        }

    for day_str, risk_val, cnt in trend_points:
        bucket = buckets.get(day_str)
        if bucket is None:
            continue
        bucket["total"] += cnt
        if risk_val == RiskCategory.LOW.value:
            bucket["safe"] += cnt
        elif risk_val == RiskCategory.MEDIUM.value:
            bucket["suspicious"] += cnt
        elif risk_val in (
            RiskCategory.HIGH.value,
            RiskCategory.CRITICAL.value,
        ):
            bucket["malicious"] += cnt
        else:
            bucket["unknown"] += cnt

    daily_trends = [
        DailyTrendPoint(date=day_str, **counts)
        for day_str, counts in buckets.items()
    ]
    recent_scans = [_to_history_item(record) for record in recent_records]
    service_status = await build_status_response(runtime)

    safe_count = distribution[RiskCategory.LOW.value]
    suspicious_count = distribution[RiskCategory.MEDIUM.value]
    malicious_count = (
        distribution[RiskCategory.HIGH.value]
        + distribution[RiskCategory.CRITICAL.value]
    )
    unknown_count = distribution[RiskCategory.UNKNOWN.value]

    return DashboardOverviewResponse(
        total_scans=total_scans,
        safe_count=safe_count,
        suspicious_count=suspicious_count,
        malicious_count=malicious_count,
        critical_and_high_count=malicious_count,
        unknown_count=unknown_count,
        risk_distribution=distribution,
        daily_trends=daily_trends,
        recent_scans=recent_scans,
        service_status=service_status,
        timestamp=now,
    )
