import asyncio
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import ErrorResponse
from backend.security import emit_security_event
from core.domain_intel.network import SsrfBlockedError, validate_intel_target
from core.runtime import DeltaRuntime
from core.vulnerabilities.models import (
    AssessmentStatus,
    AssetImportance,
    CveRecord,
    MatchConfidence,
    PriorityBreakdown,
    SoftwareObservation,
    VulnerabilityAssessmentReport,
    VulnerabilityFinding,
    VulnerabilityProviderStatus,
    normalize_cve_id,
)
from database.connection import DatabaseError

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerability Intelligence"])


class SoftwareHintInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_identifier: str | None = Field(default=None, max_length=512)
    vendor: str | None = Field(default=None, max_length=128)
    product: str = Field(min_length=1, max_length=128)
    version: str | None = Field(default=None, max_length=64)
    asset_importance: AssetImportance | None = None


class VulnerabilityAssessmentRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "target": "example.com",
                "asset_importance": "high",
                "software_hints": [
                    {"product": "nginx", "version": "1.25.2"},
                ],
                "http_headers": {"Server": "nginx/1.25.2"},
            }
        },
    )

    target: str = Field(min_length=1, max_length=2048)
    asset_importance: AssetImportance = "medium"
    software_hints: list[SoftwareHintInput] = Field(default_factory=list, max_length=20)
    http_headers: dict[str, str] = Field(default_factory=dict, max_length=32)
    intel_scan_id: str | None = Field(default=None, max_length=64)
    discovery_id: str | None = Field(default=None, max_length=64)


class CveLookupResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve_id: str
    found: bool
    cve: CveRecord | None = None
    provider_statuses: list[VulnerabilityProviderStatus]


class VulnerabilityAssessmentSummaryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: str
    target: str
    assessment_status: AssessmentStatus
    finding_count: int = Field(ge=0)
    kev_count: int = Field(ge=0)
    highest_priority: int | None = Field(default=None, ge=0, le=100)
    created_at: datetime


class VulnerabilityAssessmentListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[VulnerabilityAssessmentSummaryItem]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class VulnerabilityFindingsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: str
    items: list[VulnerabilityFinding]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class PrioritizedFindingItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve_id: str
    asset_identifier: str
    product: str
    detected_version: str | None = None
    match_confidence: MatchConfidence
    official_cvss_score: float | None = None
    official_cvss_severity: str
    official_epss_score: float | None = None
    official_epss_percentile: float | None = None
    cisa_kev_listed: bool
    priority: PriorityBreakdown


class PrioritizationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: str
    target: str
    kev_match_count: int
    highest_priority_score: int | None = None
    items: list[PrioritizedFindingItem]


def _parse_uuid(raw_id: str) -> str:
    try:
        return str(UUID(raw_id))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid UUID identifier.",
        ) from exc


async def _enforce_rate_limit(
    request: Request,
    identity: ApiIdentity,
    runtime: DeltaRuntime,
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


@router.get(
    "/cve/{cve_id}",
    response_model=CveLookupResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid CVE identifier."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        429: {"model": ErrorResponse, "description": "Per-API-key rate limit exceeded."},
        503: {"model": ErrorResponse, "description": "Vulnerability module disabled."},
    },
    summary="Look up a single CVE across NVD, CVE.org, CISA KEV, and FIRST EPSS",
)
async def lookup_cve_endpoint(
    cve_id: str,
    request: Request,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> CveLookupResponse:
    if not runtime.settings.vuln_intel_enabled or runtime.vulnerability_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability intelligence module is disabled.",
        )

    try:
        normalized_cve = normalize_cve_id(cve_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    await _enforce_rate_limit(request, identity, runtime)

    try:
        record, statuses = await asyncio.wait_for(
            runtime.vulnerability_service.lookup_cve(normalized_cve),
            timeout=max(10.0, runtime.settings.vuln_http_timeout * 3.0),
        )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="CVE lookup timed out.",
        ) from exc

    return CveLookupResponse(
        cve_id=normalized_cve,
        found=record is not None,
        cve=record,
        provider_statuses=statuses,
    )


@router.post(
    "/assess",
    response_model=VulnerabilityAssessmentReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or restricted target."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        429: {"model": ErrorResponse, "description": "Per-API-key rate limit exceeded."},
        503: {"model": ErrorResponse, "description": "Vulnerability module disabled."},
        504: {"model": ErrorResponse, "description": "Assessment timed out."},
    },
    summary="Run passive vulnerability correlation and prioritization for an asset",
)
async def assess_vulnerability_endpoint(
    request: Request,
    payload: VulnerabilityAssessmentRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> VulnerabilityAssessmentReport:
    if not runtime.settings.vuln_intel_enabled or runtime.vulnerability_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability intelligence module is disabled.",
        )

    try:
        detected = validate_intel_target(payload.target)
    except SsrfBlockedError as exc:
        await emit_security_event(
            request,
            event_type="ssrf_blocked",
            status_code=status.HTTP_400_BAD_REQUEST,
            identity_id=identity.identity_id,
            diagnostic_message="Blocked vulnerability assessment target pointing to a restricted destination.",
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

    intel_id = _parse_uuid(payload.intel_scan_id) if payload.intel_scan_id else None
    disc_id = _parse_uuid(payload.discovery_id) if payload.discovery_id else None

    await _enforce_rate_limit(request, identity, runtime)

    target_norm = (detected.get("domain") or detected["normalized"]).strip()
    hints = [
        SoftwareObservation(
            asset_identifier=(item.asset_identifier or target_norm).strip(),
            vendor=item.vendor.strip() if item.vendor else None,
            product=item.product.strip(),
            version=item.version.strip() if item.version else None,
            evidence_source="analyst_api",
            evidence_detail="Submitted in vulnerability assessment request",
            asset_importance=item.asset_importance or payload.asset_importance,
        )
        for item in payload.software_hints
    ]

    bounded_headers = {
        k.strip()[:64]: v.strip()[:256]
        for k, v in payload.http_headers.items()
        if k.strip() and v.strip()
    }

    try:
        return await asyncio.wait_for(
            runtime.vulnerability_service.assess_target(
                payload.target,
                api_identity=identity.identity_id,
                software_hints=hints or None,
                http_headers=bounded_headers or None,
                intel_scan_id=intel_id,
                discovery_id=disc_id,
                asset_importance=payload.asset_importance,
            ),
            timeout=max(15.0, runtime.settings.vuln_http_timeout * 5.0),
        )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Vulnerability assessment timed out.",
        ) from exc


@router.get(
    "/assessments",
    response_model=VulnerabilityAssessmentListResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        503: {"model": ErrorResponse, "description": "Database unavailable."},
    },
    summary="List historical vulnerability assessments owned by the authenticated API key",
)
async def list_vulnerability_assessments(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    target: Annotated[str | None, Query(max_length=512)] = None,
    search: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> VulnerabilityAssessmentListResponse:
    if runtime.vulnerability_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability storage is temporarily unavailable.",
        )

    try:
        items, total = await asyncio.to_thread(
            runtime.vulnerability_repository.list_api_assessments,
            identity.identity_id,
            target=target,
            search=search,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability storage is temporarily unavailable.",
        ) from exc

    return VulnerabilityAssessmentListResponse(
        items=[VulnerabilityAssessmentSummaryItem(**item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get(
    "/assessments/{assessment_id}",
    response_model=VulnerabilityAssessmentReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid assessment ID."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        404: {"model": ErrorResponse, "description": "Assessment not found."},
        503: {"model": ErrorResponse, "description": "Database unavailable."},
    },
    summary="Retrieve a complete vulnerability assessment report",
)
async def get_vulnerability_report(
    assessment_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> VulnerabilityAssessmentReport:
    valid_id = _parse_uuid(assessment_id)
    if runtime.vulnerability_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability storage is temporarily unavailable.",
        )

    try:
        payload = await asyncio.to_thread(
            runtime.vulnerability_repository.get_api_assessment_report,
            valid_id,
            identity.identity_id,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability storage is temporarily unavailable.",
        ) from exc

    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No vulnerability assessment with that ID is available for this API key.",
        )
    return VulnerabilityAssessmentReport(**payload)


@router.get(
    "/assessments/{assessment_id}/findings",
    response_model=VulnerabilityFindingsResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid assessment ID."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        404: {"model": ErrorResponse, "description": "Assessment not found."},
        503: {"model": ErrorResponse, "description": "Database unavailable."},
    },
    summary="List paginated and filterable vulnerability findings for an owned assessment",
)
async def get_assessment_findings(
    assessment_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    confidence: Annotated[MatchConfidence | None, Query()] = None,
    kev_only: Annotated[bool, Query()] = False,
    search: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> VulnerabilityFindingsResponse:
    valid_id = _parse_uuid(assessment_id)
    if runtime.vulnerability_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability storage is temporarily unavailable.",
        )

    try:
        result = await asyncio.to_thread(
            runtime.vulnerability_repository.list_api_findings,
            valid_id,
            identity.identity_id,
            confidence=confidence,
            kev_only=kev_only,
            search=search,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability storage is temporarily unavailable.",
        ) from exc

    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No vulnerability assessment with that ID is available for this API key.",
        )
    rows, total = result
    return VulnerabilityFindingsResponse(
        assessment_id=valid_id,
        items=[VulnerabilityFinding(**row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(rows)) < total,
    )


@router.get(
    "/assessments/{assessment_id}/prioritization",
    response_model=PrioritizationResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid assessment ID."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        404: {"model": ErrorResponse, "description": "Assessment not found."},
        503: {"model": ErrorResponse, "description": "Database unavailable."},
    },
    summary="Retrieve prioritized vulnerability breakdown separating official CVSS/EPSS/KEV from DELTA priority",
)
async def get_assessment_prioritization(
    assessment_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> PrioritizationResponse:
    report = await get_vulnerability_report(assessment_id, identity, runtime)
    return PrioritizationResponse(
        assessment_id=report.assessment_id,
        target=report.target,
        kev_match_count=report.kev_match_count,
        highest_priority_score=report.highest_priority_score,
        items=[
            PrioritizedFindingItem(
                cve_id=f.cve.cve_id,
                asset_identifier=f.asset_identifier,
                product=f.software.product,
                detected_version=f.software.version,
                match_confidence=f.match_confidence,
                official_cvss_score=f.cve.cvss.score,
                official_cvss_severity=f.cve.cvss.severity,
                official_epss_score=f.cve.epss.epss_score,
                official_epss_percentile=f.cve.epss.percentile,
                cisa_kev_listed=f.cve.kev.listed,
                priority=f.priority,
            )
            for f in report.findings
        ],
    )
