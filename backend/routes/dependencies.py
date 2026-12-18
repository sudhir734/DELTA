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
from core.dependency_intel.models import (
    DependencyEdge,
    DependencyGraphStats,
    DependencyIntelReport,
    DependencyNode,
    DependencyRiskSummary,
    DependencyVulnerabilityMatch,
    Ecosystem,
    PackageMetadataResult,
    ProviderStatusEntry,
    ScanStatus,
    SecretIntelFinding,
    SupplyChainFinding,
)
from core.dependency_intel.service import (
    export_dependency_report_csv,
    export_dependency_report_json,
)
from core.models import RiskCategory
from core.repo_scanner.models import parse_github_repo_target
from core.runtime import DeltaRuntime
from database.connection import DatabaseError

router = APIRouter(
    prefix="/dependencies", tags=["Dependency & Secret Intelligence (M12)"]
)


class DependencyScanRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "target": "https://github.com/octocat/Hello-World",
                "include_registry": True,
                "include_vulnerabilities": True,
            }
        },
    )

    target: str = Field(
        min_length=3,
        max_length=2048,
        description="GitHub repository identifier as 'owner/repo' or HTTPS URL.",
    )
    include_registry: bool = True
    include_vulnerabilities: bool = True


class DependencyScanSummaryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    submitted_target: str
    full_name: str
    scan_status: ScanStatus
    overall_risk_score: int | None = None
    overall_risk_category: RiskCategory
    dependency_risk_score: int = Field(ge=0, le=100)
    secret_exposure_score: int = Field(ge=0, le=100)
    supply_chain_score: int = Field(ge=0, le=100)
    direct_count: int = Field(ge=0)
    transitive_count: int = Field(ge=0)
    vulnerable_count: int = Field(ge=0)
    secret_count: int = Field(ge=0)
    supply_chain_count: int = Field(ge=0)
    created_at: datetime


class DependencyScanListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[DependencyScanSummaryItem]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class DependencyGraphResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    full_name: str
    graph_stats: DependencyGraphStats
    nodes: list[DependencyNode]
    edges: list[DependencyEdge]


class DependencyVulnsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    items: list[DependencyVulnerabilityMatch]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class DependencySecretsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    items: list[SecretIntelFinding]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class DependencySupplyChainResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    items: list[SupplyChainFinding]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class DependencyScanOverviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    full_name: str
    scan_status: ScanStatus
    graph_stats: DependencyGraphStats
    risk_summary: DependencyRiskSummary
    vulnerable_count: int = Field(ge=0)
    secret_count: int = Field(ge=0)
    supply_chain_count: int = Field(ge=0)
    provider_statuses: list[ProviderStatusEntry]
    started_at: datetime
    completed_at: datetime


def _parse_uuid(raw_id: str) -> str:
    try:
        return str(UUID(raw_id))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid dependency scan identifier format.",
        ) from exc


async def _enforce_rate_limit(
    request: Request, identity: ApiIdentity, runtime: DeltaRuntime
) -> None:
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


async def _load_owned_report(
    scan_id: str, identity: ApiIdentity, runtime: DeltaRuntime
) -> DependencyIntelReport:
    valid_id = _parse_uuid(scan_id)
    if runtime.dependency_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence storage is temporarily unavailable.",
        )
    try:
        payload = await asyncio.to_thread(
            runtime.dependency_repository.get_api_report,
            valid_id,
            identity.identity_id,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence storage is temporarily unavailable.",
        ) from exc
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No dependency intelligence scan with that ID is available for this API key.",
        )
    return DependencyIntelReport(**payload)


@router.post(
    "/scan",
    response_model=DependencyIntelReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid GitHub repository target."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded."},
        503: {"model": ErrorResponse, "description": "Dependency service unavailable."},
    },
    summary="Run an authenticated M12 dependency, CVE, secret & supply-chain repository scan",
)
async def scan_dependencies(
    request: Request,
    payload: DependencyScanRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DependencyIntelReport:
    if runtime.dependency_intel_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence service is unavailable.",
        )
    try:
        parse_github_repo_target(payload.target)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    await _enforce_rate_limit(request, identity, runtime)

    try:
        return await asyncio.wait_for(
            runtime.dependency_intel_service.scan_repository(
                payload.target,
                api_identity=identity.identity_id,
                include_registry=payload.include_registry,
                include_vulnerabilities=payload.include_vulnerabilities,
            ),
            timeout=max(30.0, runtime.settings.repo_http_timeout * 6.0),
        )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Dependency intelligence scan timed out.",
        ) from exc


@router.get(
    "/scans",
    response_model=DependencyScanListResponse,
    summary="List M12 dependency intelligence scans owned by this API key",
)
async def list_dependency_scans(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DependencyScanListResponse:
    if runtime.dependency_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence storage is temporarily unavailable.",
        )
    try:
        rows, total = await asyncio.to_thread(
            runtime.dependency_repository.list_api_scans,
            identity.identity_id,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence storage is temporarily unavailable.",
        ) from exc

    items = [
        DependencyScanSummaryItem(
            scan_id=str(r["id"]),
            submitted_target=str(r["submitted_target"]),
            full_name=str(r["full_name"]),
            scan_status=r["scan_status"],
            overall_risk_score=r["overall_risk_score"],
            overall_risk_category=RiskCategory(str(r["overall_risk_category"])),
            dependency_risk_score=int(r["dependency_risk_score"]),
            secret_exposure_score=int(r["secret_exposure_score"]),
            supply_chain_score=int(r["supply_chain_score"]),
            direct_count=int(r["direct_count"]),
            transitive_count=int(r["transitive_count"]),
            vulnerable_count=int(r["vulnerable_count"]),
            secret_count=int(r["secret_count"]),
            supply_chain_count=int(r["supply_chain_count"]),
            created_at=datetime.fromisoformat(str(r["created_at"])),
        )
        for r in rows
    ]
    return DependencyScanListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get(
    "/scans/{scan_id}",
    response_model=DependencyScanOverviewResponse,
    summary="Retrieve summary metrics and risk breakdown for an owned M12 scan",
)
async def get_dependency_scan_overview(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DependencyScanOverviewResponse:
    report = await _load_owned_report(scan_id, identity, runtime)
    return DependencyScanOverviewResponse(
        scan_id=report.scan_id,
        full_name=report.full_name,
        scan_status=report.scan_status,
        graph_stats=report.graph_stats,
        risk_summary=report.risk_summary,
        vulnerable_count=len({v.node_id for v in report.vulnerabilities}),
        secret_count=len(report.secrets),
        supply_chain_count=len(report.supply_chain_findings),
        provider_statuses=report.provider_statuses,
        started_at=report.started_at,
        completed_at=report.completed_at,
    )


@router.get(
    "/scans/{scan_id}/report",
    response_model=DependencyIntelReport,
    summary="Retrieve the complete M12 dependency, secret & supply-chain report",
)
async def get_dependency_scan_report(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DependencyIntelReport:
    return await _load_owned_report(scan_id, identity, runtime)


@router.get(
    "/scans/{scan_id}/graph",
    response_model=DependencyGraphResponse,
    summary="Retrieve the dependency graph nodes and parent-child edges for an owned M12 scan",
)
async def get_dependency_scan_graph(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DependencyGraphResponse:
    report = await _load_owned_report(scan_id, identity, runtime)
    return DependencyGraphResponse(
        scan_id=report.scan_id,
        full_name=report.full_name,
        graph_stats=report.graph_stats,
        nodes=report.nodes,
        edges=report.edges,
    )


@router.get(
    "/scans/{scan_id}/vulnerabilities",
    response_model=DependencyVulnsResponse,
    summary="List paginated CVE matches for an owned M12 scan",
)
async def list_dependency_scan_vulnerabilities(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    kev_only: bool = False,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DependencyVulnsResponse:
    valid_id = _parse_uuid(scan_id)
    if runtime.dependency_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence storage is temporarily unavailable.",
        )
    res = await asyncio.to_thread(
        runtime.dependency_repository.list_api_vulnerabilities,
        valid_id,
        identity.identity_id,
        kev_only=kev_only,
        limit=limit,
        offset=offset,
    )
    if res is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No dependency scan with that ID is available for this API key.",
        )
    rows, total = res
    return DependencyVulnsResponse(
        scan_id=valid_id,
        items=[DependencyVulnerabilityMatch(**r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(rows)) < total,
    )


@router.get(
    "/scans/{scan_id}/secrets",
    response_model=DependencySecretsResponse,
    summary="List paginated masked secret intelligence findings for an owned M12 scan",
)
async def list_dependency_scan_secrets(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    provider: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DependencySecretsResponse:
    valid_id = _parse_uuid(scan_id)
    if runtime.dependency_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence storage is temporarily unavailable.",
        )
    res = await asyncio.to_thread(
        runtime.dependency_repository.list_api_secrets,
        valid_id,
        identity.identity_id,
        provider=provider,
        limit=limit,
        offset=offset,
    )
    if res is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No dependency scan with that ID is available for this API key.",
        )
    rows, total = res
    return DependencySecretsResponse(
        scan_id=valid_id,
        items=[SecretIntelFinding(**r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(rows)) < total,
    )


@router.get(
    "/scans/{scan_id}/supply-chain",
    response_model=DependencySupplyChainResponse,
    summary="List paginated supply-chain risk indicators for an owned M12 scan",
)
async def list_dependency_scan_supply_chain(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    severity: Annotated[str | None, Query(max_length=16)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DependencySupplyChainResponse:
    valid_id = _parse_uuid(scan_id)
    if runtime.dependency_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence storage is temporarily unavailable.",
        )
    res = await asyncio.to_thread(
        runtime.dependency_repository.list_api_supply_chain,
        valid_id,
        identity.identity_id,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    if res is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No dependency scan with that ID is available for this API key.",
        )
    rows, total = res
    return DependencySupplyChainResponse(
        scan_id=valid_id,
        items=[SupplyChainFinding(**r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(rows)) < total,
    )


@router.get(
    "/packages/{ecosystem}/{package_name:path}",
    response_model=PackageMetadataResult,
    summary="Look up package metadata safely via official allowlisted registry adapters",
)
async def lookup_package_metadata(
    request: Request,
    ecosystem: Ecosystem,
    package_name: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> PackageMetadataResult:
    if runtime.dependency_intel_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dependency intelligence service is unavailable.",
        )
    await _enforce_rate_limit(request, identity, runtime)
    result = await runtime.dependency_intel_service._registry.lookup_package(
        ecosystem, package_name
    )
    if result.status == "INVALID_REQUEST":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result.error_message or "Invalid package identifier.",
        )
    return result


@router.get(
    "/scans/{scan_id}/export",
    summary="Export an owned M12 dependency, secret (masked) & supply-chain report as JSON or CSV",
)
async def export_dependency_scan(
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
        content = export_dependency_report_csv(report)
        filename = f"delta_deps_{safe_repo}_{report.scan_id[:8]}.csv"
        media_type = "text/csv; charset=utf-8"
    else:
        content = export_dependency_report_json(report)
        filename = f"delta_deps_{safe_repo}_{report.scan_id[:8]}.json"
        media_type = "application/json; charset=utf-8"

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
