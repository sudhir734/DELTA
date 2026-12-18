from __future__ import annotations

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.security import emit_security_event
from core.monitoring.baselines import build_baseline_snapshot, make_versioned_baseline
from core.monitoring.hunter import validate_rule_conditions
from core.monitoring.models import (
    AlertSeverity,
    AlertStatus,
    AssetBaseline,
    AssetChange,
    AssetImportance,
    AssetType,
    HuntRunResult,
    MonitoredAsset,
    MonitoringAlert,
    MonitoringDashboardSummary,
    MonitoringExecution,
    MonitoringJob,
    MonitoringModule,
    MonitoringProfile,
    MonitoringRunOutcome,
    MonitoringStatus,
    OwnershipStatus,
    SensitivityLevel,
    ThreatDetection,
    ThreatHuntingRule,
)
from core.monitoring.service import TenantLimitError
from core.runtime import DeltaRuntime
from database.connection import DatabaseError
from database.investigation_repository import make_tenant_scope
from database.monitoring_repository import (
    DuplicateMonitoredAssetError,
    DuplicateMonitoringJobError,
)

router = APIRouter(
    prefix="/monitoring",
    tags=["Continuous Monitoring & Threat Hunting (M14)"],
)


class CreateAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=2048)
    asset_type: AssetType | None = None
    display_name: str | None = Field(default=None, max_length=512)
    description: str = Field(default="", max_length=1000)
    importance: AssetImportance = "medium"
    profile_id: str = Field(default="builtin:standard", min_length=1, max_length=128)
    interval_hours: int | None = Field(default=None, ge=1, le=720)
    ownership_status: OwnershipStatus = "declared"
    ownership_evidence: str = Field(default="", max_length=500)


class UpdateAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=512)
    description: str | None = Field(default=None, max_length=1000)
    importance: AssetImportance | None = None
    monitoring_status: MonitoringStatus | None = None
    ownership_status: OwnershipStatus | None = None
    ownership_evidence: str | None = Field(default=None, max_length=500)
    profile_id: str | None = Field(default=None, min_length=1, max_length=128)
    interval_hours: int | None = Field(default=None, ge=1, le=720)


class CreateProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    modules: list[MonitoringModule] = Field(min_length=1, max_length=10)
    interval_hours: int = Field(default=12, ge=1, le=720)
    max_duration_seconds: int = Field(default=300, ge=10, le=3600)
    max_provider_requests: int = Field(default=25, ge=1, le=200)
    sensitivity: SensitivityLevel = "medium"
    alert_threshold: AlertSeverity = "LOW"
    max_retries: int = Field(default=3, ge=0, le=10)


class CreateRuleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=1000)
    category: str = Field(default="custom", min_length=1, max_length=64)
    severity: AlertSeverity = "MEDIUM"
    enabled: bool = True
    conditions: dict[str, Any]
    data_sources: list[str] = Field(default_factory=lambda: ["M8"])
    recommended_action: str = Field(min_length=1, max_length=500)


class UpdateRuleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    severity: AlertSeverity | None = None
    conditions: dict[str, Any] | None = None
    recommended_action: str | None = Field(default=None, min_length=1, max_length=500)


class RunHuntRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=2048)
    asset_id: str | None = Field(default=None, max_length=64)
    rule_ids: list[str] = Field(default_factory=list, max_length=30)
    create_investigation_on_match: bool = True


class AttachAlertInvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str | None = Field(default=None, max_length=64)


class PaginatedAssetsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[MonitoredAsset]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class PaginatedJobsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[MonitoringJob]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class PaginatedExecutionsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[MonitoringExecution]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class PaginatedChangesResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AssetChange]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class PaginatedAlertsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[MonitoringAlert]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class PaginatedDetectionsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ThreatDetection]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


def _require_m14(runtime: DeltaRuntime):
    if runtime.monitoring_service is None or runtime.monitoring_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Continuous monitoring service is unavailable.",
        )
    if not runtime.monitoring_service.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Continuous monitoring module is disabled.",
        )
    return runtime.monitoring_service, runtime.monitoring_repository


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
                f"Rate limit exceeded. Maximum {decision.limit} requests/min; "
                f"retry after {decision.retry_after_seconds}s."
            ),
            headers={"Retry-After": str(decision.retry_after_seconds)},
        )


# ------------------------------------------------------------------
# Assets
# ------------------------------------------------------------------
@router.post("/assets", response_model=MonitoredAsset)
async def create_asset(
    request: Request,
    payload: CreateAssetRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoredAsset:
    svc, _ = _require_m14(runtime)
    await _enforce_rate_limit(request, identity, runtime)
    try:
        return await svc.register_asset(
            raw_target=payload.target,
            asset_type=payload.asset_type,
            display_name=payload.display_name,
            description=payload.description,
            importance=payload.importance,
            profile_id=payload.profile_id,
            interval_hours=payload.interval_hours,
            ownership_status=payload.ownership_status,
            ownership_evidence=payload.ownership_evidence,
            api_identity=identity.identity_id,
        )
    except DuplicateMonitoredAssetError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except TenantLimitError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/assets", response_model=PaginatedAssetsResponse)
async def list_assets(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    search: Annotated[str | None, Query(max_length=120)] = None,
    asset_type: AssetType | None = None,
    monitoring_status: Annotated[MonitoringStatus | None, Query(alias="status")] = None,
    importance: AssetImportance | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedAssetsResponse:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        items, total = await asyncio.to_thread(
            repo.list_assets,
            tenant_scope=scope,
            search=search,
            asset_type=asset_type,
            status=monitoring_status,
            importance=importance,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database error.") from exc
    return PaginatedAssetsResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@router.get("/assets/{asset_id}", response_model=MonitoredAsset)
async def get_asset(
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoredAsset:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    asset = await asyncio.to_thread(repo.get_asset, asset_id, tenant_scope=scope)
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return asset


@router.patch("/assets/{asset_id}", response_model=MonitoredAsset)
async def update_asset(
    asset_id: str,
    payload: UpdateAssetRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoredAsset:
    svc, _ = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        upd = await svc.update_asset(
            asset_id=asset_id,
            tenant_scope=scope,
            display_name=payload.display_name,
            description=payload.description,
            importance=payload.importance,
            monitoring_status=payload.monitoring_status,
            ownership_status=payload.ownership_status,
            ownership_evidence=payload.ownership_evidence,
            profile_id=payload.profile_id,
            interval_hours=payload.interval_hours,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if upd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return upd


@router.delete("/assets/{asset_id}")
async def delete_asset(
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> dict[str, Any]:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    deleted = await asyncio.to_thread(repo.delete_asset, asset_id, tenant_scope=scope)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return {"deleted": True, "asset_id": asset_id}


@router.post("/assets/{asset_id}/enable", response_model=MonitoredAsset)
async def enable_asset(
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoredAsset:
    svc, _ = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    upd = await svc.update_asset(
        asset_id=asset_id, tenant_scope=scope, monitoring_status="active"
    )
    if upd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return upd


@router.post("/assets/{asset_id}/disable", response_model=MonitoredAsset)
async def disable_asset(
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoredAsset:
    svc, _ = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    upd = await svc.update_asset(
        asset_id=asset_id, tenant_scope=scope, monitoring_status="disabled"
    )
    if upd is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return upd


@router.post("/assets/{asset_id}/scan", response_model=MonitoringRunOutcome)
async def scan_asset_now(
    request: Request,
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringRunOutcome:
    svc, _ = _require_m14(runtime)
    await _enforce_rate_limit(request, identity, runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        res = await svc.enqueue_and_run_asset(
            asset_id=asset_id,
            tenant_scope=scope,
            api_identity=identity.identity_id,
            trigger_type="manual",
            execute_now=True,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DuplicateMonitoringJobError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except TenantLimitError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    assert isinstance(res, MonitoringRunOutcome)
    return res


@router.get("/assets/{asset_id}/history", response_model=PaginatedExecutionsResponse)
async def get_asset_history(
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedExecutionsResponse:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    asset = await asyncio.to_thread(repo.get_asset, asset_id, tenant_scope=scope)
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    items, total = await asyncio.to_thread(
        repo.list_executions, tenant_scope=scope, asset_id=asset_id, limit=limit, offset=offset
    )
    return PaginatedExecutionsResponse(
        items=items, total=total, limit=limit, offset=offset, has_more=(offset + len(items)) < total
    )


@router.get("/assets/{asset_id}/changes", response_model=PaginatedChangesResponse)
async def get_asset_changes(
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedChangesResponse:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    asset = await asyncio.to_thread(repo.get_asset, asset_id, tenant_scope=scope)
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    items, total = await asyncio.to_thread(
        repo.list_changes, tenant_scope=scope, asset_id=asset_id, limit=limit, offset=offset
    )
    return PaginatedChangesResponse(
        items=items, total=total, limit=limit, offset=offset, has_more=(offset + len(items)) < total
    )


@router.get("/assets/{asset_id}/baseline", response_model=AssetBaseline)
async def get_asset_baseline(
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> AssetBaseline:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    base = await asyncio.to_thread(repo.get_current_baseline, asset_id, tenant_scope=scope)
    if base is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Baseline not yet captured for this asset.")
    return base


@router.post("/assets/{asset_id}/baseline", response_model=AssetBaseline)
async def rebuild_asset_baseline(
    request: Request,
    asset_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> AssetBaseline:
    svc, repo = _require_m14(runtime)
    await _enforce_rate_limit(request, identity, runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    asset = await asyncio.to_thread(repo.get_asset, asset_id, tenant_scope=scope)
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    try:
        res = await svc.enqueue_and_run_asset(
            asset_id=asset_id,
            tenant_scope=scope,
            api_identity=identity.identity_id,
            trigger_type="manual",
            execute_now=True,
        )
        assert isinstance(res, MonitoringRunOutcome)
        if res.baseline is not None:
            return res.baseline
    except DuplicateMonitoringJobError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    snap, refs, _ = build_baseline_snapshot(asset_id=asset.asset_id, tenant_scope=scope)
    cur = await asyncio.to_thread(repo.get_current_baseline, asset_id, tenant_scope=scope)
    return await asyncio.to_thread(
        repo.save_baseline_version,
        make_versioned_baseline(
            asset_id=asset.asset_id,
            tenant_scope=scope,
            previous_version=cur.version if cur else 0,
            snapshot=snap,
            source_refs=refs,
        ),
    )


# ------------------------------------------------------------------
# Jobs & Scheduler
# ------------------------------------------------------------------
@router.get("/jobs", response_model=PaginatedJobsResponse)
async def list_jobs(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    asset_id: str | None = None,
    job_status: Annotated[str | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedJobsResponse:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    items, total = await asyncio.to_thread(
        repo.list_jobs, tenant_scope=scope, asset_id=asset_id, status=job_status, limit=limit, offset=offset
    )
    return PaginatedJobsResponse(
        items=items, total=total, limit=limit, offset=offset, has_more=(offset + len(items)) < total
    )


@router.get("/jobs/{job_id}", response_model=MonitoringJob)
async def get_job(
    job_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringJob:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    job = await asyncio.to_thread(repo.get_job, job_id, tenant_scope=scope)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    return job


@router.post("/jobs/{job_id}/cancel", response_model=MonitoringJob)
async def cancel_job(
    job_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringJob:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    job = await asyncio.to_thread(repo.cancel_job, job_id, tenant_scope=scope)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found.")
    return job


@router.post("/scheduler/run")
async def run_scheduler_sweep(
    request: Request,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> dict[str, Any]:
    svc, _ = _require_m14(runtime)
    await _enforce_rate_limit(request, identity, runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    outcomes = await svc.run_due_schedules(tenant_scope=scope)
    return {
        "executed_count": len(outcomes),
        "job_ids": [o.job.job_id for o in outcomes],
    }


# ------------------------------------------------------------------
# Alerts
# ------------------------------------------------------------------
@router.get("/alerts", response_model=PaginatedAlertsResponse)
async def list_alerts(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    asset_id: str | None = None,
    alert_status: Annotated[AlertStatus | None, Query(alias="status")] = None,
    severity: AlertSeverity | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedAlertsResponse:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    items, total = await asyncio.to_thread(
        repo.list_alerts,
        tenant_scope=scope,
        asset_id=asset_id,
        status=alert_status,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    return PaginatedAlertsResponse(
        items=items, total=total, limit=limit, offset=offset, has_more=(offset + len(items)) < total
    )


@router.get("/alerts/{alert_id}", response_model=MonitoringAlert)
async def get_alert(
    alert_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringAlert:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    al = await asyncio.to_thread(repo.get_alert, alert_id, tenant_scope=scope)
    if al is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return al


@router.post("/alerts/{alert_id}/acknowledge", response_model=MonitoringAlert)
async def acknowledge_alert(
    alert_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringAlert:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    al = await asyncio.to_thread(
        repo.update_alert_status,
        alert_id=alert_id,
        tenant_scope=scope,
        new_status="ACKNOWLEDGED",
        actor_label=f"api:{identity.identity_id}",
    )
    if al is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return al


@router.post("/alerts/{alert_id}/resolve", response_model=MonitoringAlert)
async def resolve_alert(
    alert_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringAlert:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    al = await asyncio.to_thread(
        repo.update_alert_status,
        alert_id=alert_id,
        tenant_scope=scope,
        new_status="RESOLVED",
        actor_label=f"api:{identity.identity_id}",
    )
    if al is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return al


@router.post("/alerts/{alert_id}/investigate", response_model=MonitoringAlert)
async def escalate_alert_to_investigation(
    alert_id: str,
    payload: AttachAlertInvestigationRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringAlert:
    svc, _ = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        return await svc.attach_alert_to_investigation(
            alert_id=alert_id,
            tenant_scope=scope,
            investigation_id=payload.investigation_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc


# ------------------------------------------------------------------
# Profiles & Threat Hunting
# ------------------------------------------------------------------
@router.get("/profiles", response_model=list[MonitoringProfile])
async def list_profiles(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> list[MonitoringProfile]:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    return await asyncio.to_thread(repo.list_profiles, tenant_scope=scope)


@router.post("/profiles", response_model=MonitoringProfile)
async def create_profile(
    payload: CreateProfileRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringProfile:
    svc, _ = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        return await svc.create_custom_profile(
            tenant_scope=scope,
            name=payload.name,
            modules=payload.modules,
            interval_hours=payload.interval_hours,
            max_duration_seconds=payload.max_duration_seconds,
            max_provider_requests=payload.max_provider_requests,
            sensitivity=payload.sensitivity,
            alert_threshold=payload.alert_threshold,
            max_retries=payload.max_retries,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/hunting/rules", response_model=list[ThreatHuntingRule])
async def list_hunting_rules(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> list[ThreatHuntingRule]:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    return await asyncio.to_thread(repo.list_hunting_rules, tenant_scope=scope)


@router.post("/hunting/rules", response_model=ThreatHuntingRule)
async def create_hunting_rule(
    payload: CreateRuleRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> ThreatHuntingRule:
    svc, _ = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        return await svc.create_hunting_rule(
            tenant_scope=scope,
            name=payload.name,
            description=payload.description,
            category=payload.category,
            severity=payload.severity,
            conditions=payload.conditions,
            data_sources=payload.data_sources,
            recommended_action=payload.recommended_action,
            enabled=payload.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.patch("/hunting/rules/{rule_id}", response_model=ThreatHuntingRule)
async def update_hunting_rule(
    rule_id: str,
    payload: UpdateRuleRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> ThreatHuntingRule:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    clean_cond = None
    if payload.conditions is not None:
        try:
            clean_cond = validate_rule_conditions(payload.conditions)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    upd = await asyncio.to_thread(
        repo.update_hunting_rule,
        rule_id=rule_id,
        tenant_scope=scope,
        enabled=payload.enabled,
        severity=payload.severity,
        conditions=clean_cond,
        recommended_action=payload.recommended_action,
    )
    if upd is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom tenant hunting rule not found (built-in global rules are read-only).",
        )
    return upd


@router.get("/hunting/detections", response_model=PaginatedDetectionsResponse)
async def list_detections(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    asset_id: str | None = None,
    severity: AlertSeverity | None = None,
    detection_kind: str | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedDetectionsResponse:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    items, total = await asyncio.to_thread(
        repo.list_detections,
        tenant_scope=scope,
        asset_id=asset_id,
        severity=severity,
        detection_kind=detection_kind,
        limit=limit,
        offset=offset,
    )
    return PaginatedDetectionsResponse(
        items=items, total=total, limit=limit, offset=offset, has_more=(offset + len(items)) < total
    )


@router.post("/hunt", response_model=HuntRunResult)
async def trigger_threat_hunt(
    request: Request,
    payload: RunHuntRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> HuntRunResult:
    svc, _ = _require_m14(runtime)
    await _enforce_rate_limit(request, identity, runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        return await svc.run_threat_hunt(
            target=payload.target,
            tenant_scope=scope,
            asset_id=payload.asset_id,
            rule_ids=payload.rule_ids,
            api_identity=identity.identity_id,
            create_investigation_on_match=payload.create_investigation_on_match,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/hunt/{hunt_id}", response_model=HuntRunResult)
async def get_hunt(
    hunt_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> HuntRunResult:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    hunt = await asyncio.to_thread(repo.get_hunt_result, hunt_id, tenant_scope=scope)
    if hunt is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Hunt execution not found.")
    return hunt


@router.get("/dashboard/summary", response_model=MonitoringDashboardSummary)
async def get_monitoring_dashboard_summary(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> MonitoringDashboardSummary:
    _, repo = _require_m14(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    return await asyncio.to_thread(repo.get_dashboard_summary, tenant_scope=scope)
