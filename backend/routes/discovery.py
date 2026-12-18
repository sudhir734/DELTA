import asyncio
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import ErrorResponse
from backend.security import emit_security_event
from core.discovery.models import (
    DiscoveryAssetType,
    DiscoveryConfidence,
    DiscoveryProviderStatus,
    DiscoveryReport,
    DiscoveryStatus,
    DiscoverySubdomain,
)
from core.discovery.subdomain_collector import normalize_root_domain
from core.domain_intel.network import SsrfBlockedError
from core.runtime import DeltaRuntime
from database.connection import DatabaseError

router = APIRouter(prefix="/discovery", tags=["Subdomain & URL Discovery"])


class DiscoveryScanRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "target": "example.com",
                "authorize_subdomains": ["api.example.com"],
                "include_crawl": True,
            }
        },
    )

    target: str = Field(
        min_length=1,
        max_length=2048,
        description="Public root domain or URL whose root domain will be investigated.",
    )
    authorize_subdomains: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Optional explicit list of in-scope subdomains authorized for bounded HTML/JS crawling.",
    )
    include_crawl: bool = Field(
        default=True,
        description="Whether to inspect robots.txt, sitemap.xml, bounded public HTML, and static JS text.",
    )


class DiscoveryScanSummaryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discovery_id: str
    submitted_target: str
    root_domain: str
    discovery_status: DiscoveryStatus
    subdomain_count: int = Field(ge=0)
    url_count: int = Field(ge=0)
    endpoint_count: int = Field(ge=0)
    created_at: datetime


class DiscoveryScanListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[DiscoveryScanSummaryItem]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class DiscoveryStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discovery_id: str
    root_domain: str
    discovery_status: DiscoveryStatus
    subdomain_count: int = Field(ge=0)
    url_count: int = Field(ge=0)
    endpoint_count: int = Field(ge=0)
    provider_statuses: list[DiscoveryProviderStatus]
    started_at: datetime
    completed_at: datetime


class DiscoverySubdomainListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discovery_id: str
    root_domain: str
    items: list[DiscoverySubdomain]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


class DiscoveryAssetItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_type: DiscoveryAssetType
    value: str
    hostname: str | None = None
    related_ip: str | None = None
    source: str
    confidence: DiscoveryConfidence
    http_status: int | None = None
    evidence: str | None = None
    discovered_at: datetime


class DiscoveryAssetListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discovery_id: str
    root_domain: str
    items: list[DiscoveryAssetItem]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


def _validate_uuid(discovery_id: str) -> str:
    try:
        return str(UUID(discovery_id))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid discovery scan ID format.",
        ) from exc


async def _load_owned_report(
    discovery_id: str,
    identity: ApiIdentity,
    runtime: DeltaRuntime,
) -> DiscoveryReport:
    normalized_id = _validate_uuid(discovery_id)
    if runtime.discovery_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Discovery storage is unavailable.",
        )
    try:
        payload = await asyncio.to_thread(
            runtime.discovery_repository.get_api_discovery_report,
            normalized_id,
            identity.identity_id,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Discovery storage is temporarily unavailable.",
        ) from exc

    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No discovery scan with that ID is available for this API key.",
        )
    return DiscoveryReport(**payload)


@router.post(
    "/scan",
    response_model=DiscoveryReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or restricted domain target."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        429: {"model": ErrorResponse, "description": "Per-API-key rate limit exceeded."},
        503: {"model": ErrorResponse, "description": "Discovery module disabled."},
        504: {"model": ErrorResponse, "description": "Discovery scan timed out."},
    },
    summary="Start and return a passive subdomain & bounded URL/JS discovery scan",
)
async def start_discovery_scan(
    request: Request,
    payload: DiscoveryScanRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DiscoveryReport:
    if not runtime.settings.discovery_enabled or runtime.discovery_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Subdomain & URL discovery module is disabled.",
        )

    try:
        normalize_root_domain(payload.target)
    except SsrfBlockedError as exc:
        await emit_security_event(
            request,
            event_type="ssrf_blocked",
            status_code=status.HTTP_400_BAD_REQUEST,
            identity_id=identity.identity_id,
            diagnostic_message="Blocked discovery target pointing to a restricted destination.",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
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
            runtime.discovery_service.discover(
                payload.target,
                authorize_subdomains=payload.authorize_subdomains,
                include_crawl=payload.include_crawl,
                api_identity=identity.identity_id,
            ),
            timeout=runtime.settings.api_request_timeout_seconds,
        )
    except SsrfBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Subdomain & URL discovery module is disabled.",
        ) from exc
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Discovery scan timed out.",
        ) from exc


@router.get(
    "/scans",
    response_model=DiscoveryScanListResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        503: {"model": ErrorResponse, "description": "Discovery storage unavailable."},
    },
    summary="List paginated M9 discovery scans owned by the authenticated API key",
)
async def list_discovery_scans(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    root_domain: Annotated[str | None, Query(max_length=253)] = None,
    scan_status: Annotated[DiscoveryStatus | None, Query(alias="status")] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DiscoveryScanListResponse:
    if runtime.discovery_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Discovery storage is unavailable.",
        )
    try:
        rows, total = await asyncio.to_thread(
            runtime.discovery_repository.list_api_discovery_scans,
            identity.identity_id,
            root_domain=root_domain,
            status=scan_status,
            search=search,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Discovery storage is temporarily unavailable.",
        ) from exc

    items = [DiscoveryScanSummaryItem(**row) for row in rows]
    return DiscoveryScanListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get(
    "/{discovery_id}/status",
    response_model=DiscoveryStatusResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid discovery ID format."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        404: {"model": ErrorResponse, "description": "Discovery scan not found."},
    },
    summary="Retrieve discovery scan status and provider diagnostics",
)
async def get_discovery_status(
    discovery_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DiscoveryStatusResponse:
    report = await _load_owned_report(discovery_id, identity, runtime)
    return DiscoveryStatusResponse(
        discovery_id=report.discovery_id,
        root_domain=report.root_domain,
        discovery_status=report.discovery_status,
        subdomain_count=report.subdomain_count,
        url_count=report.url_count,
        endpoint_count=report.endpoint_count,
        provider_statuses=report.provider_statuses,
        started_at=report.started_at,
        completed_at=report.completed_at,
    )


@router.get(
    "/{discovery_id}/subdomains",
    response_model=DiscoverySubdomainListResponse,
    summary="Retrieve discovered subdomains with search and pagination",
)
async def get_discovery_subdomains(
    discovery_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    search: Annotated[str | None, Query(max_length=200)] = None,
    confidence: Annotated[DiscoveryConfidence | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DiscoverySubdomainListResponse:
    report = await _load_owned_report(discovery_id, identity, runtime)
    filtered = report.subdomains
    if search and search.strip():
        needle = search.strip().lower()
        filtered = [
            s
            for s in filtered
            if needle in s.hostname.lower()
            or any(needle in src.lower() for src in s.sources)
        ]
    if confidence is not None:
        filtered = [s for s in filtered if s.confidence == confidence]
    total = len(filtered)
    sliced = filtered[offset : offset + limit]
    return DiscoverySubdomainListResponse(
        discovery_id=report.discovery_id,
        root_domain=report.root_domain,
        items=sliced,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{discovery_id}/urls",
    response_model=DiscoveryAssetListResponse,
    summary="Retrieve discovered public URLs, sitemap entries, and interesting paths",
)
async def get_discovery_urls(
    discovery_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    asset_type: Annotated[
        Literal["public_url", "sitemap_entry", "interesting_path"] | None,
        Query(),
    ] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DiscoveryAssetListResponse:
    normalized_id = _validate_uuid(discovery_id)
    report = await _load_owned_report(normalized_id, identity, runtime)
    types = (
        [asset_type]
        if asset_type is not None
        else ["public_url", "sitemap_entry", "interesting_path"]
    )
    assert runtime.discovery_repository is not None
    res = await asyncio.to_thread(
        runtime.discovery_repository.list_api_discovery_assets,
        normalized_id,
        identity.identity_id,
        asset_types=types,
        search=search,
        limit=limit,
        offset=offset,
    )
    rows, total = res if res is not None else ([], 0)
    return DiscoveryAssetListResponse(
        discovery_id=report.discovery_id,
        root_domain=report.root_domain,
        items=[DiscoveryAssetItem(**row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{discovery_id}/endpoints",
    response_model=DiscoveryAssetListResponse,
    summary="Retrieve extracted API and JavaScript endpoints",
)
async def get_discovery_endpoints(
    discovery_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    asset_type: Annotated[
        Literal["api_endpoint", "javascript_endpoint"] | None, Query()
    ] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DiscoveryAssetListResponse:
    normalized_id = _validate_uuid(discovery_id)
    report = await _load_owned_report(normalized_id, identity, runtime)
    types = (
        [asset_type]
        if asset_type is not None
        else ["api_endpoint", "javascript_endpoint"]
    )
    assert runtime.discovery_repository is not None
    res = await asyncio.to_thread(
        runtime.discovery_repository.list_api_discovery_assets,
        normalized_id,
        identity.identity_id,
        asset_types=types,
        search=search,
        limit=limit,
        offset=offset,
    )
    rows, total = res if res is not None else ([], 0)
    return DiscoveryAssetListResponse(
        discovery_id=report.discovery_id,
        root_domain=report.root_domain,
        items=[DiscoveryAssetItem(**row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{discovery_id}",
    response_model=DiscoveryReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid discovery ID format."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        404: {"model": ErrorResponse, "description": "Discovery report not found."},
    },
    summary="Retrieve the complete M9 discovery report",
)
async def get_discovery_report(
    discovery_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DiscoveryReport:
    return await _load_owned_report(discovery_id, identity, runtime)
