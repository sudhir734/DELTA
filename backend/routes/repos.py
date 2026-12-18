import asyncio
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import ErrorResponse
from backend.security import emit_security_event
from core.models import ConfidenceLevel, RiskCategory
from core.repo_scanner.models import (
    FindingCategory,
    FindingSeverity,
    RepoDependencyObservation,
    RepoFinding,
    RepoMetadata,
    RepoProviderStatus,
    RepoRiskSummary,
    RepoScanReport,
    RepoScanStatus,
    parse_github_repo_target,
)
from core.repo_scanner.service import (
    export_repo_report_csv,
    export_repo_report_json,
)
from core.runtime import DeltaRuntime
from database.connection import DatabaseError

router = APIRouter(prefix="/repos", tags=["GitHub Repository Scanner"])


class RepoScanRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {"target": "https://github.com/octocat/Hello-World"}
        },
    )

    target: str = Field(
        min_length=3,
        max_length=2048,
        description="GitHub repository identifier as 'owner/repo' or HTTPS URL.",
    )


class RepoScanSummaryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    submitted_target: str
    full_name: str
    scan_status: RepoScanStatus
    risk_score: int | None = None
    risk_category: RiskCategory
    confidence: ConfidenceLevel
    finding_count: int = Field(ge=0)
    secret_count: int = Field(ge=0)
    dependency_count: int = Field(ge=0)
    files_analyzed: int = Field(ge=0)
    created_at: datetime


class RepoScanListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[RepoScanSummaryItem]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class RepoScanStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    full_name: str
    scan_status: RepoScanStatus
    risk_summary: RepoRiskSummary
    finding_count: int = Field(ge=0)
    secret_count: int = Field(ge=0)
    dependency_count: int = Field(ge=0)
    files_analyzed: int = Field(ge=0)
    provider_statuses: list[RepoProviderStatus]
    started_at: datetime
    completed_at: datetime


class RepoFindingsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    items: list[RepoFinding]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class RepoDependenciesResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    items: list[RepoDependencyObservation]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


def _parse_uuid(raw_id: str) -> str:
    try:
        return str(UUID(raw_id))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid repository scan ID format.",
        ) from exc


@router.post(
    "/scan",
    response_model=RepoScanReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid repository target."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded."},
        503: {"model": ErrorResponse, "description": "Repository scanner disabled."},
        504: {"model": ErrorResponse, "description": "Scan timed out."},
    },
    summary="Submit and run a safe static security scan of a GitHub repository",
)
async def submit_repo_scan(
    request: Request,
    payload: RepoScanRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> RepoScanReport:
    if not runtime.settings.repo_scanner_enabled or runtime.repo_scanner_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub repository scanner module is disabled.",
        )

    try:
        parse_github_repo_target(payload.target)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    decision = runtime.rate_limiter.check_and_consume(identity.rate_limit_key)
    if not decision.allowed:
        await emit_security_event(
            request,
            event_type="rate_limit_exceeded",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            identity_id=identity.identity_id,
            diagnostic_message=(
                f"API identity exceeded {decision.limit} requests/minute limit."
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Rate limit exceeded. Maximum {decision.limit} requests per "
                f"minute; retry after {decision.retry_after_seconds} second(s)."
            ),
            headers={"Retry-After": str(decision.retry_after_seconds)},
        )

    try:
        return await asyncio.wait_for(
            runtime.repo_scanner_service.scan_repository(
                payload.target,
                api_identity=identity.identity_id,
            ),
            timeout=max(20.0, runtime.settings.repo_http_timeout * 5.0),
        )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Repository security scan timed out.",
        ) from exc


@router.get(
    "/scans",
    response_model=RepoScanListResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        503: {"model": ErrorResponse, "description": "Storage unavailable."},
    },
    summary="List repository scans owned by the authenticated API key",
)
async def list_repo_scans(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    search: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RepoScanListResponse:
    if runtime.repo_scanner_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        )
    try:
        items, total = await asyncio.to_thread(
            runtime.repo_scanner_repository.list_api_repo_scans,
            identity.identity_id,
            search=search,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        ) from exc

    return RepoScanListResponse(
        items=[RepoScanSummaryItem(**item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


async def _load_owned_report(
    scan_id: str,
    identity: ApiIdentity,
    runtime: DeltaRuntime,
) -> RepoScanReport:
    valid_id = _parse_uuid(scan_id)
    if runtime.repo_scanner_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        )
    try:
        payload = await asyncio.to_thread(
            runtime.repo_scanner_repository.get_api_repo_report,
            valid_id,
            identity.identity_id,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        ) from exc

    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No repository scan with that ID is available for this API key.",
        )
    return RepoScanReport(**payload)


@router.get(
    "/scans/{scan_id}",
    response_model=RepoScanReport,
    summary="Retrieve a complete repository security report",
)
async def get_repo_scan_report(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> RepoScanReport:
    return await _load_owned_report(scan_id, identity, runtime)


@router.get(
    "/scans/{scan_id}/status",
    response_model=RepoScanStatusResponse,
    summary="Retrieve compact status & risk summary for an owned repository scan",
)
async def get_repo_scan_status(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> RepoScanStatusResponse:
    report = await _load_owned_report(scan_id, identity, runtime)
    return RepoScanStatusResponse(
        scan_id=report.scan_id,
        full_name=report.full_name,
        scan_status=report.scan_status,
        risk_summary=report.risk_summary,
        finding_count=len(report.findings),
        secret_count=len(report.secret_summary),
        dependency_count=len(report.dependencies),
        files_analyzed=sum(1 for f in report.files_inspected if f.analyzed),
        provider_statuses=report.provider_statuses,
        started_at=report.started_at,
        completed_at=report.completed_at,
    )


@router.get(
    "/scans/{scan_id}/metadata",
    response_model=RepoMetadata,
    summary="Retrieve stored GitHub metadata for an owned repository scan",
)
async def get_repo_scan_metadata(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> RepoMetadata:
    valid_id = _parse_uuid(scan_id)
    if runtime.repo_scanner_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        )
    try:
        payload = await asyncio.to_thread(
            runtime.repo_scanner_repository.get_api_repo_metadata,
            valid_id,
            identity.identity_id,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        ) from exc

    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No repository metadata found for that scan ID.",
        )
    return RepoMetadata(**payload)


@router.get(
    "/scans/{scan_id}/findings",
    response_model=RepoFindingsResponse,
    summary="List paginated and filterable static/workflow/secret findings",
)
async def get_repo_scan_findings(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    category: Annotated[FindingCategory | None, Query()] = None,
    severity: Annotated[FindingSeverity | None, Query()] = None,
    search: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RepoFindingsResponse:
    valid_id = _parse_uuid(scan_id)
    if runtime.repo_scanner_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        )
    try:
        result = await asyncio.to_thread(
            runtime.repo_scanner_repository.list_api_repo_findings,
            valid_id,
            identity.identity_id,
            category=category,
            severity=severity,
            search=search,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        ) from exc

    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No repository scan with that ID is available for this API key.",
        )
    rows, total = result
    return RepoFindingsResponse(
        scan_id=valid_id,
        items=[RepoFinding(**r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(rows)) < total,
    )


@router.get(
    "/scans/{scan_id}/dependencies",
    response_model=RepoDependenciesResponse,
    summary="List extracted dependency manifest observations for an owned repository scan",
)
async def get_repo_scan_dependencies(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    ecosystem: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RepoDependenciesResponse:
    valid_id = _parse_uuid(scan_id)
    if runtime.repo_scanner_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        )
    try:
        result = await asyncio.to_thread(
            runtime.repo_scanner_repository.list_api_repo_dependencies,
            valid_id,
            identity.identity_id,
            ecosystem=ecosystem,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Repository scan storage is temporarily unavailable.",
        ) from exc

    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No repository scan with that ID is available for this API key.",
        )
    rows, total = result
    return RepoDependenciesResponse(
        scan_id=valid_id,
        items=[RepoDependencyObservation(**r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(rows)) < total,
    )


@router.get(
    "/scans/{scan_id}/export",
    summary="Export an owned repository security report as JSON or CSV (secrets masked)",
)
async def export_repo_scan(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    format: Annotated[Literal["json", "csv"], Query()] = "json",
) -> Response:
    report = await _load_owned_report(scan_id, identity, runtime)
    safe_repo = "".join(
        ch if ch.isalnum() or ch in "-_" else "_" for ch in report.full_name
    )[:64]
    if format == "csv":
        content = export_repo_report_csv(report)
        filename = f"delta_repo_{safe_repo}_{report.scan_id[:8]}.csv"
        media_type = "text/csv; charset=utf-8"
    else:
        content = export_repo_report_json(report)
        filename = f"delta_repo_{safe_repo}_{report.scan_id[:8]}.json"
        media_type = "application/json; charset=utf-8"

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
