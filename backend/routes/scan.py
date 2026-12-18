import asyncio
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import ErrorResponse, ScanRequest, ScanResponse
from backend.security import emit_security_event, validate_api_target
from core.runtime import DeltaRuntime
from database.connection import DatabaseError
from database.repository import ScanRepository

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Scan"])


@router.post(
    "/scan",
    response_model=ScanResponse,
    responses={
        400: {
            "model": ErrorResponse,
            "description": "Invalid or restricted target (SSRF protection).",
        },
        401: {"model": ErrorResponse, "description": "Missing or invalid API key."},
        413: {"model": ErrorResponse, "description": "Request body too large."},
        422: {"model": ErrorResponse, "description": "Malformed JSON payload."},
        429: {
            "model": ErrorResponse,
            "description": "Per-API-key rate limit exceeded.",
        },
        504: {"model": ErrorResponse, "description": "Scan request timed out."},
    },
    summary="Analyze a URL, domain, or IP address",
    description=(
        "Validates the target, enforces per-API-key rate limits and M4 provider "
        "controls (quota, cache, concurrency, retries), persists the scan under "
        "the authenticated API identity, and returns the risk assessment."
    ),
)
async def create_scan(
    request: Request,
    payload: ScanRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> ScanResponse:
    try:
        detected = validate_api_target(payload.target)
    except ValueError as exc:
        detail = str(exc)
        if "non-public" in detail or "restricted" in detail:
            await emit_security_event(
                request,
                event_type="ssrf_blocked",
                status_code=status.HTTP_400_BAD_REQUEST,
                identity_id=identity.identity_id,
                diagnostic_message="Blocked scan target pointing to a restricted address.",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=detail,
        ) from exc

    decision = runtime.rate_limiter.check_and_consume(identity.rate_limit_key)
    if not decision.allowed:
        await emit_security_event(
            request,
            event_type="rate_limit_exceeded",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            identity_id=identity.identity_id,
            diagnostic_message=(
                f"API identity exceeded {decision.limit} scans/minute limit."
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
        analysis_response = await asyncio.wait_for(
            runtime.analysis_service.analyze(detected),
            timeout=runtime.settings.api_request_timeout_seconds,
        )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Scan request timed out.",
        ) from exc

    analysis = analysis_response.analysis
    scan_status = ScanRepository.status_for_analysis(analysis)

    persisted = False
    if runtime.scan_repository is not None:
        try:
            saved_scan = await asyncio.to_thread(
                runtime.scan_repository.save_api_scan,
                identity.identity_id,
                analysis,
            )
            persisted = True
        except DatabaseError as exc:
            logger.error(
                "API scan persistence failed (%s).",
                type(exc).__name__,
            )
        else:
            await runtime.n8n_client.send_scan_completed(saved_scan)

    return ScanResponse(
        scan_id=analysis.scan_id,
        target=analysis.target,
        target_type=analysis.target_type,
        scan_time=analysis.scan_time,
        scan_status=scan_status,
        risk_score=analysis.assessment.risk_score,
        risk_category=analysis.assessment.category,
        confidence=analysis.assessment.confidence,
        reasons=analysis.assessment.reasons,
        evidence_summary=analysis.assessment.evidence_summary,
        missing_sources=analysis.assessment.missing_sources,
        provider_results=analysis.provider_results,
        persisted=persisted,
    )
