import asyncio
import logging
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import ErrorResponse
from backend.security import parse_iso_date_param
from core.report_storage import sanitize_filename
from core.reporting import (
    IndividualScanReport,
    ScanSummaryReport,
    SummaryPeriod,
)
from core.runtime import DeltaRuntime
from database.connection import DatabaseError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/reports", tags=["Reports"])

_ALLOWED_EXPORT_FORMATS = frozenset({"json", "csv"})


@router.get(
    "/export",
    responses={
        200: {
            "description": "Exported scan history in JSON or CSV format.",
            "content": {
                "application/json": {},
                "text/csv": {},
            },
        },
        400: {
            "model": ErrorResponse,
            "description": "Invalid export format or date range.",
        },
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        503: {"model": ErrorResponse, "description": "Scan history unavailable."},
    },
    summary="Export authenticated API key scan history",
    description=(
        "Exports paginated, optionally date-filtered scan history strictly owned "
        "by the authenticated API identity in JSON or CSV format."
    ),
)
async def export_reports(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    format: Annotated[
        str,
        Query(description="Export format: json or csv."),
    ] = "json",
    start_date: Annotated[
        str | None,
        Query(description="Optional inclusive UTC ISO-8601 start date/time."),
    ] = None,
    end_date: Annotated[
        str | None,
        Query(description="Optional inclusive UTC ISO-8601 end date/time."),
    ] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Response:
    export_format = format.strip().lower()
    if export_format not in _ALLOWED_EXPORT_FORMATS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported export format. Allowed formats: json, csv.",
        )

    start_at = parse_iso_date_param(start_date, is_end=False, field_name="start_date")
    end_at = parse_iso_date_param(end_date, is_end=True, field_name="end_date")
    if start_at is not None and end_at is not None and start_at > end_at:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_date must not be after end_date.",
        )

    bounded_limit = min(limit, runtime.settings.report_max_export_records)
    if runtime.scan_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is unavailable.",
        )

    try:
        records, total = await asyncio.to_thread(
            runtime.scan_repository.get_api_scans_in_range,
            identity.identity_id,
            start_at=start_at,
            end_at=end_at,
            limit=bounded_limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is temporarily unavailable.",
        ) from exc

    if export_format == "json":
        body = runtime.reporting_service.export_json(
            records,
            total_records=total,
            start_at=start_at,
            end_at=end_at,
        )
        media_type = "application/json; charset=utf-8"
        ext: Literal["json", "csv"] = "json"
    else:
        body = runtime.reporting_service.export_csv(records)
        media_type = "text/csv; charset=utf-8"
        ext = "csv"

    try:
        stored_path = await asyncio.to_thread(
            runtime.report_storage.store_export,
            body,
            prefix="export",
            owner_tag=identity.identity_id,
            extension=ext,
        )
        safe_filename = sanitize_filename(stored_path.name)
    except (OSError, ValueError) as exc:
        logger.warning(
            "Report artifact storage skipped (%s).",
            type(exc).__name__,
        )
        safe_filename = sanitize_filename(f"delta_export.{ext}")

    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Total-Records": str(total),
            "X-Exported-Records": str(len(records)),
        },
    )


@router.get(
    "/summary",
    response_model=ScanSummaryReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid summary parameters."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        503: {"model": ErrorResponse, "description": "Scan history unavailable."},
    },
    summary="Generate daily or weekly scan summary",
    description=(
        "Aggregates scans owned by the authenticated API identity over a daily "
        "(24h), weekly (7d), or custom UTC date range."
    ),
)
async def get_report_summary(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    period: Annotated[
        SummaryPeriod,
        Query(description="Summary window: daily or weekly."),
    ] = "daily",
    start_date: Annotated[
        str | None,
        Query(description="Optional UTC ISO-8601 window start."),
    ] = None,
    end_date: Annotated[
        str | None,
        Query(description="Optional UTC ISO-8601 window end."),
    ] = None,
) -> ScanSummaryReport:
    start_at = parse_iso_date_param(start_date, is_end=False, field_name="start_date")
    end_at = parse_iso_date_param(end_date, is_end=True, field_name="end_date")
    try:
        resolved_period, window_start, window_end = (
            runtime.reporting_service.resolve_summary_window(
                period,
                start_at=start_at,
                end_at=end_at,
            )
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if runtime.scan_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is unavailable.",
        )

    try:
        records, _ = await asyncio.to_thread(
            runtime.scan_repository.get_api_scans_in_range,
            identity.identity_id,
            start_at=window_start,
            end_at=window_end,
            limit=runtime.settings.report_max_export_records,
            offset=0,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is temporarily unavailable.",
        ) from exc

    return runtime.reporting_service.build_summary(
        records,
        period=resolved_period,
        period_start=window_start,
        period_end=window_end,
    )


@router.get(
    "/{scan_id}",
    response_model=IndividualScanReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid scan ID format."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        404: {"model": ErrorResponse, "description": "Report not found for this key."},
        503: {"model": ErrorResponse, "description": "Scan history unavailable."},
    },
    summary="Generate an individual scan report",
    description=(
        "Returns a detailed intelligence report for a single scan owned by the "
        "authenticated API key."
    ),
)
async def get_individual_report(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> IndividualScanReport:
    try:
        normalized_id = str(UUID(scan_id))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid scan ID format.",
        ) from exc

    if runtime.scan_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is unavailable.",
        )

    try:
        record = await asyncio.to_thread(
            runtime.scan_repository.get_api_scan_by_id,
            normalized_id,
            identity.identity_id,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is temporarily unavailable.",
        ) from exc

    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No report with that ID is available for this API key.",
        )

    return runtime.reporting_service.build_individual_report(record)
