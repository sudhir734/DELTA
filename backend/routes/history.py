import asyncio
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import ErrorResponse, HistoryItemResponse, HistoryResponse
from backend.security import parse_iso_date_param
from core.models import RiskCategory
from core.runtime import DeltaRuntime
from database.connection import DatabaseError
from database.models import ScanRecord, ScanTargetType

router = APIRouter(tags=["History"])


def _to_history_item(record: ScanRecord) -> HistoryItemResponse:
    return HistoryItemResponse(
        scan_id=record.id,
        target=record.target,
        target_type=record.target_type,
        scan_status=record.scan_status,
        risk_score=record.risk_score,
        risk_category=record.risk_category,
        confidence=record.confidence,
        provider_results=record.provider_results,
        created_at=record.created_at,
    )


@router.get(
    "/history",
    response_model=HistoryResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        503: {"model": ErrorResponse, "description": "Scan history unavailable."},
    },
    summary="List authenticated API key scan history",
    description=(
        "Returns paginated scan history owned strictly by the authenticated API "
        "key identity."
    ),
)
async def list_history(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    limit: Annotated[int, Query(ge=1, le=100)] = 10,
    offset: Annotated[int, Query(ge=0)] = 0,
    search: Annotated[
        str | None,
        Query(max_length=200, description="Substring match on target or scan ID."),
    ] = None,
    risk_category: Annotated[RiskCategory | None, Query()] = None,
    target_type: Annotated[ScanTargetType | None, Query()] = None,
    start_date: Annotated[str | None, Query()] = None,
    end_date: Annotated[str | None, Query()] = None,
) -> HistoryResponse:
    if runtime.scan_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is unavailable.",
        )

    start_at = parse_iso_date_param(
        start_date, is_end=False, field_name="start_date"
    )
    end_at = parse_iso_date_param(end_date, is_end=True, field_name="end_date")
    if start_at is not None and end_at is not None and start_at > end_at:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_date must not be after end_date.",
        )

    try:
        records, total = await asyncio.to_thread(
            runtime.scan_repository.get_api_scans_in_range,
            identity.identity_id,
            start_at=start_at,
            end_at=end_at,
            search=search,
            risk_category=risk_category,
            target_type=target_type,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan history storage is temporarily unavailable.",
        ) from exc

    items = [_to_history_item(record) for record in records]
    return HistoryResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get(
    "/history/{scan_id}",
    response_model=HistoryItemResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid scan ID format."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        404: {"model": ErrorResponse, "description": "Scan not found for this key."},
        503: {"model": ErrorResponse, "description": "Scan history unavailable."},
    },
    summary="Get one scan belonging to the authenticated API key",
)
async def get_history_item(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> HistoryItemResponse:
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
            detail="No scan with that ID is available for this API key.",
        )

    return _to_history_item(record)
