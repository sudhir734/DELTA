import asyncio
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import ErrorResponse
from backend.security import emit_security_event
from core.domain_intel.models import DomainIntelReport
from core.domain_intel.network import SsrfBlockedError, validate_intel_target
from core.models import TargetType
from core.runtime import DeltaRuntime
from database.connection import DatabaseError

router = APIRouter(prefix="/intel", tags=["Domain & IP Intelligence"])


class IntelRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "target": "example.com",
                "authorize_active_tls": False,
            }
        },
    )

    target: str = Field(
        min_length=1,
        max_length=2048,
        description="Public URL, domain, or IPv4/IPv6 address.",
    )
    authorize_active_tls: bool | None = Field(
        default=None,
        description=(
            "Explicit authorization for active TLS handshake probing on port 443. "
            "When false or omitted (unless enabled globally), passive intelligence "
            "runs without connecting directly to the target host."
        ),
    )


class IntelLookupResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report: DomainIntelReport
    historical_scans: list[DomainIntelReport] = Field(default_factory=list)


async def _run_intel(
    *,
    request: Request,
    payload: IntelRequest,
    identity: ApiIdentity,
    runtime: DeltaRuntime,
    expected_type: TargetType | None,
) -> DomainIntelReport:
    if not runtime.settings.domain_intel_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Domain & IP intelligence module is disabled.",
        )

    try:
        detected = validate_intel_target(payload.target)
    except SsrfBlockedError as exc:
        await emit_security_event(
            request,
            event_type="ssrf_blocked",
            status_code=status.HTTP_400_BAD_REQUEST,
            identity_id=identity.identity_id,
            diagnostic_message="Blocked domain/IP intel target pointing to a restricted address.",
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

    if expected_type is not None and detected["type"] != expected_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Expected a valid public {expected_type.upper()} target.",
        )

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
            runtime.domain_intel_service.analyze(
                payload.target,
                expected_type=expected_type,
                authorize_active_tls=payload.authorize_active_tls,
                api_identity=identity.identity_id,
            ),
            timeout=runtime.settings.api_request_timeout_seconds,
        )
    except SsrfBlockedError as exc:
        await emit_security_event(
            request,
            event_type="ssrf_blocked",
            status_code=status.HTTP_400_BAD_REQUEST,
            identity_id=identity.identity_id,
            diagnostic_message="Blocked domain/IP intel target pointing to a restricted address.",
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
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Domain & IP intelligence module is disabled.",
        ) from exc
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Domain & IP intelligence request timed out.",
        ) from exc


@router.post(
    "/analyze",
    response_model=DomainIntelReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or restricted target."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        429: {"model": ErrorResponse, "description": "Per-API-key rate limit exceeded."},
        504: {"model": ErrorResponse, "description": "Investigation timed out."},
    },
    summary="Unified Domain, URL, or IP intelligence analysis",
)
async def analyze_unified_intel(
    request: Request,
    payload: IntelRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DomainIntelReport:
    return await _run_intel(
        request=request,
        payload=payload,
        identity=identity,
        runtime=runtime,
        expected_type=None,
    )


@router.post(
    "/domain",
    response_model=DomainIntelReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or restricted domain."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        429: {"model": ErrorResponse, "description": "Per-API-key rate limit exceeded."},
        504: {"model": ErrorResponse, "description": "Investigation timed out."},
    },
    summary="Domain intelligence analysis (DNS, RDAP, IP/ASN, TLS, threat intel)",
)
async def analyze_domain_intel(
    request: Request,
    payload: IntelRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DomainIntelReport:
    return await _run_intel(
        request=request,
        payload=payload,
        identity=identity,
        runtime=runtime,
        expected_type="domain",
    )


@router.post(
    "/ip",
    response_model=DomainIntelReport,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or restricted IP."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        429: {"model": ErrorResponse, "description": "Per-API-key rate limit exceeded."},
        504: {"model": ErrorResponse, "description": "Investigation timed out."},
    },
    summary="IPv4/IPv6 intelligence analysis (ASN, network prefix, PTR, threat intel)",
)
async def analyze_ip_intel(
    request: Request,
    payload: IntelRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> DomainIntelReport:
    return await _run_intel(
        request=request,
        payload=payload,
        identity=identity,
        runtime=runtime,
        expected_type="ip",
    )


@router.get(
    "/{scan_id}",
    response_model=IntelLookupResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid scan ID format."},
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        404: {"model": ErrorResponse, "description": "Intelligence report not found."},
        503: {"model": ErrorResponse, "description": "Storage unavailable."},
    },
    summary="Retrieve stored M8 intelligence report and historical target comparisons",
)
async def get_intel_report(
    scan_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> IntelLookupResponse:
    try:
        normalized_id = str(UUID(scan_id))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid scan ID format.",
        ) from exc

    if runtime.intel_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Intelligence storage is unavailable.",
        )

    try:
        payload = await asyncio.to_thread(
            runtime.intel_repository.get_api_intel_report,
            normalized_id,
            identity.identity_id,
        )
        if payload is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No intelligence report with that ID is available for this API key.",
            )
        report = DomainIntelReport(**payload)
        history_payloads = await asyncio.to_thread(
            runtime.intel_repository.get_recent_api_intel_for_target,
            report.normalized_target,
            identity.identity_id,
            exclude_scan_id=report.scan_id,
            limit=5,
        )
    except DatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Intelligence storage is temporarily unavailable.",
        ) from exc

    historical_scans = [DomainIntelReport(**item) for item in history_payloads]
    return IntelLookupResponse(
        report=report,
        historical_scans=historical_scans,
    )
