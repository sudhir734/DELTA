import asyncio
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from backend.auth import ApiIdentity, require_api_identity
from backend.dependencies import get_runtime
from backend.schemas import ErrorResponse
from backend.security import emit_security_event
from core.runtime import DeltaRuntime
from core.unified_intel.entities import normalize_entity_value
from core.unified_intel.models import (
    AnalystNote,
    CorrelationConfidence,
    EntityType,
    EvidenceRecord,
    EvidenceType,
    GraphSnapshot,
    InvestigationPriority,
    InvestigationRecord,
    InvestigationReport,
    InvestigationStatus,
    NormalizedEntity,
    ObservationKind,
    RelationshipType,
    TimelineEvent,
    UnifiedRiskAssessment,
)
from core.unified_intel.service import (
    export_investigation_report_csv,
    export_investigation_report_json,
)
from database.connection import DatabaseError
from database.investigation_repository import make_tenant_scope

investigations_router = APIRouter(
    prefix="/investigations",
    tags=["Unified Investigations (M13)"],
)
intelligence_router = APIRouter(
    prefix="/intelligence",
    tags=["Unified Intelligence Graph (M13)"],
)


class CreateInvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=2000)
    priority: InvestigationPriority = "MEDIUM"
    initial_targets: list[str] = Field(default_factory=list, max_length=20)
    run_missing_scans: bool = False


class UpdateInvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=256)
    description: str | None = Field(default=None, max_length=2000)
    status: InvestigationStatus | None = None
    priority: InvestigationPriority | None = None


class AddEntityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=2048)
    entity_type: EntityType | None = None
    correlate: bool = True
    run_missing_scans: bool = False


class AddEvidenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_id: str | None = Field(default=None, max_length=512)
    evidence_type: EvidenceType = "external_reference"
    summary: str = Field(min_length=1, max_length=500)
    source_record_ref: str = Field(default="api-submission", min_length=1, max_length=256)
    confidence: CorrelationConfidence = "HIGH"
    payload: dict[str, Any] = Field(default_factory=dict)


class AddNoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=4000)
    entity_id: str | None = Field(default=None, max_length=512)


class CorrelateTargetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=2048)
    entity_type: EntityType | None = None
    run_missing_scans: bool = False


class InvestigationListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[InvestigationRecord]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class EntityListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str
    items: list[NormalizedEntity]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class TimelineListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str
    items: list[TimelineEvent]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    has_more: bool


class EvidenceListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str
    items: list[EvidenceRecord]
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
            detail="Invalid investigation identifier format.",
        ) from exc


def _require_m13(runtime: DeltaRuntime):
    if runtime.unified_investigation_service is None or runtime.investigation_repository is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unified investigation service is unavailable.",
        )
    if not runtime.unified_investigation_service.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unified investigation module is disabled.",
        )
    return runtime.unified_investigation_service, runtime.investigation_repository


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


@investigations_router.post(
    "",
    response_model=InvestigationReport,
    responses={400: {"model": ErrorResponse}, 401: {"model": ErrorResponse}},
    summary="Create a new unified investigation and correlate initial targets",
)
async def create_investigation(
    request: Request,
    payload: CreateInvestigationRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> InvestigationReport:
    svc, _ = _require_m13(runtime)
    await _enforce_rate_limit(request, identity, runtime)
    try:
        return await svc.create_investigation(
            title=payload.title,
            description=payload.description,
            priority=payload.priority,
            initial_targets=payload.initial_targets,
            run_missing_scans=payload.run_missing_scans,
            api_identity=identity.identity_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@investigations_router.get(
    "",
    response_model=InvestigationListResponse,
    summary="List and search investigations owned by the authenticated API identity",
)
async def list_investigations(
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    status_filter: Annotated[InvestigationStatus | None, Query(alias="status")] = None,
    search: Annotated[str | None, Query(max_length=120)] = None,
    include_archived: bool = True,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> InvestigationListResponse:
    _, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        items, total = await asyncio.to_thread(
            repo.list_investigations,
            tenant_scope=scope,
            status=status_filter,
            search=search,
            include_archived=include_archived,
            limit=limit,
            offset=offset,
        )
    except DatabaseError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database error.") from exc
    return InvestigationListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@investigations_router.get(
    "/{investigation_id}",
    response_model=InvestigationRecord,
    summary="Retrieve metadata and counters for an owned investigation",
)
async def get_investigation(
    investigation_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> InvestigationRecord:
    valid_id = _parse_uuid(investigation_id)
    _, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    inv = await asyncio.to_thread(repo.get_investigation, valid_id, tenant_scope=scope)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return inv


@investigations_router.patch(
    "/{investigation_id}",
    response_model=InvestigationRecord,
    summary="Update investigation status, priority, title, or description",
)
async def update_investigation(
    investigation_id: str,
    payload: UpdateInvestigationRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> InvestigationRecord:
    valid_id = _parse_uuid(investigation_id)
    svc, _ = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    updated = await svc.update_investigation(
        investigation_id=valid_id,
        tenant_scope=scope,
        title=payload.title,
        description=payload.description,
        status=payload.status,
        priority=payload.priority,
    )
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return updated


@investigations_router.delete(
    "/{investigation_id}",
    summary="Delete (or archive if archive_only=true) an owned investigation",
)
async def delete_investigation(
    investigation_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    archive_only: bool = False,
) -> dict[str, Any]:
    valid_id = _parse_uuid(investigation_id)
    svc, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    if archive_only:
        upd = await svc.update_investigation(
            investigation_id=valid_id, tenant_scope=scope, status="ARCHIVED"
        )
        if upd is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
        return {"deleted": False, "archived": True, "investigation_id": valid_id}
    deleted = await asyncio.to_thread(
        repo.delete_or_archive_investigation, valid_id, tenant_scope=scope
    )
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return {"deleted": True, "archived": False, "investigation_id": valid_id}


@investigations_router.post(
    "/{investigation_id}/entities",
    response_model=InvestigationReport,
    summary="Add a target entity to an investigation and correlate M8-M12 intelligence",
)
async def add_entity_to_investigation(
    request: Request,
    investigation_id: str,
    payload: AddEntityRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> InvestigationReport:
    valid_id = _parse_uuid(investigation_id)
    svc, _ = _require_m13(runtime)
    await _enforce_rate_limit(request, identity, runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        _ent, rep = await svc.add_entity_target(
            investigation_id=valid_id,
            raw_target=payload.target,
            entity_type=payload.entity_type,
            api_identity=identity.identity_id,
            correlate=payload.correlate,
            run_missing_scans=payload.run_missing_scans,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if rep is not None:
        return rep
    built = await svc.build_investigation_report(investigation_id=valid_id, tenant_scope=scope)
    if built is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return built


@investigations_router.delete(
    "/{investigation_id}/entities/{entity_id:path}",
    summary="Remove an entity link from an owned investigation",
)
async def remove_entity_from_investigation(
    investigation_id: str,
    entity_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> dict[str, Any]:
    valid_id = _parse_uuid(investigation_id)
    _, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    removed = await asyncio.to_thread(
        repo.unlink_entity_from_investigation,
        investigation_id=valid_id,
        tenant_scope=scope,
        entity_id=entity_id,
    )
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entity link not found.")
    return {"removed": True, "investigation_id": valid_id, "entity_id": entity_id}


@investigations_router.get(
    "/{investigation_id}/entities",
    response_model=EntityListResponse,
    summary="List resolved entities linked to an owned investigation",
)
async def list_investigation_entities(
    investigation_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EntityListResponse:
    valid_id = _parse_uuid(investigation_id)
    _, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    res = await asyncio.to_thread(
        repo.list_investigation_entities,
        valid_id,
        tenant_scope=scope,
        limit=limit,
        offset=offset,
    )
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    items, total = res
    return EntityListResponse(
        investigation_id=valid_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@investigations_router.get(
    "/{investigation_id}/graph",
    response_model=GraphSnapshot,
    summary="Retrieve bounded, filterable relationship graph for an owned investigation",
)
async def get_investigation_graph(
    investigation_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    max_depth: Annotated[int | None, Query(ge=1, le=20)] = None,
    max_nodes: Annotated[int | None, Query(ge=1, le=2000)] = None,
    max_edges: Annotated[int | None, Query(ge=1, le=5000)] = None,
    entity_type: Annotated[list[EntityType] | None, Query()] = None,
    relationship_type: Annotated[list[RelationshipType] | None, Query()] = None,
    min_confidence: CorrelationConfidence | None = None,
    observation_kind: Annotated[list[ObservationKind] | None, Query()] = None,
) -> GraphSnapshot:
    valid_id = _parse_uuid(investigation_id)
    svc, _ = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    graph = await svc.get_investigation_graph(
        investigation_id=valid_id,
        tenant_scope=scope,
        max_depth=max_depth,
        max_nodes=max_nodes,
        max_edges=max_edges,
        entity_types=entity_type,
        relationship_types=relationship_type,
        min_confidence=min_confidence,
        observation_kinds=observation_kind,
    )
    if graph is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return graph


@investigations_router.get(
    "/{investigation_id}/timeline",
    response_model=TimelineListResponse,
    summary="Retrieve chronological investigation timeline with date and type filters",
)
async def get_investigation_timeline(
    investigation_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    event_type: Annotated[str | None, Query(max_length=64)] = None,
    entity_id: Annotated[str | None, Query(max_length=512)] = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> TimelineListResponse:
    valid_id = _parse_uuid(investigation_id)
    _, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    res = await asyncio.to_thread(
        repo.list_investigation_timeline,
        valid_id,
        tenant_scope=scope,
        event_type=event_type,
        entity_id=entity_id,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
        offset=offset,
    )
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    items, total = res
    return TimelineListResponse(
        investigation_id=valid_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@investigations_router.post(
    "/{investigation_id}/evidence",
    response_model=EvidenceRecord,
    summary="Add sanitized manual evidence to an owned investigation",
)
async def add_investigation_evidence(
    investigation_id: str,
    payload: AddEvidenceRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> EvidenceRecord:
    valid_id = _parse_uuid(investigation_id)
    svc, _ = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    rec = await svc.add_manual_evidence(
        investigation_id=valid_id,
        tenant_scope=scope,
        entity_id=payload.entity_id,
        evidence_type=payload.evidence_type,
        summary=payload.summary,
        source_record_ref=payload.source_record_ref,
        confidence=payload.confidence,
        payload=payload.payload,
    )
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return rec


@investigations_router.get(
    "/{investigation_id}/evidence",
    response_model=EvidenceListResponse,
    summary="List evidence items recorded for an owned investigation",
)
async def list_investigation_evidence(
    investigation_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    evidence_type: Annotated[EvidenceType | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EvidenceListResponse:
    valid_id = _parse_uuid(investigation_id)
    _, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    res = await asyncio.to_thread(
        repo.list_investigation_evidence,
        valid_id,
        tenant_scope=scope,
        evidence_type=evidence_type,
        limit=limit,
        offset=offset,
    )
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    items, total = res
    return EvidenceListResponse(
        investigation_id=valid_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


@investigations_router.post(
    "/{investigation_id}/notes",
    response_model=AnalystNote,
    summary="Add a secret-scrubbed analyst note to an owned investigation",
)
async def add_investigation_note(
    investigation_id: str,
    payload: AddNoteRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> AnalystNote:
    valid_id = _parse_uuid(investigation_id)
    svc, _ = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    note = await svc.add_analyst_note(
        investigation_id=valid_id,
        tenant_scope=scope,
        author_label=f"api:{identity.identity_id}",
        content=payload.content,
        entity_id=payload.entity_id,
    )
    if note is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return note


@investigations_router.get(
    "/{investigation_id}/risk",
    response_model=UnifiedRiskAssessment,
    summary="Retrieve the latest unified explainable risk assessment for an owned investigation",
)
async def get_investigation_risk(
    investigation_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> UnifiedRiskAssessment:
    valid_id = _parse_uuid(investigation_id)
    _, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    inv = await asyncio.to_thread(repo.get_investigation, valid_id, tenant_scope=scope)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    risk = await asyncio.to_thread(repo.get_latest_risk_assessment, valid_id, tenant_scope=scope)
    if risk is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Risk assessment not yet generated.")
    return risk


@investigations_router.get(
    "/{investigation_id}/report",
    response_model=InvestigationReport,
    summary="Retrieve or export the complete M13 investigation report (JSON or CSV)",
)
async def get_investigation_report(
    investigation_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    format: Annotated[Literal["json", "csv"] | None, Query()] = None,
) -> Any:
    valid_id = _parse_uuid(investigation_id)
    svc, _ = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    rep = await svc.build_investigation_report(
        investigation_id=valid_id, tenant_scope=scope, persist=False
    )
    if rep is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    if format == "csv":
        return Response(
            content=export_investigation_report_csv(rep),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="delta_investigation_{valid_id[:8]}.csv"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    if format == "json":
        return Response(
            content=export_investigation_report_json(rep),
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="delta_investigation_{valid_id[:8]}.json"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    return rep


# ------------------------------------------------------------------
# Cross-Milestone Correlation & Global Tenant Entity/Graph Exploration
# ------------------------------------------------------------------
@intelligence_router.post(
    "/correlate",
    response_model=InvestigationReport,
    summary="Correlate M8-M12 intelligence for a target into a persisted investigation",
)
async def correlate_intelligence_target(
    request: Request,
    payload: CorrelateTargetRequest,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> InvestigationReport:
    svc, _ = _require_m13(runtime)
    await _enforce_rate_limit(request, identity, runtime)
    try:
        return await svc.correlate_target(
            raw_target=payload.target,
            entity_type=payload.entity_type,
            run_missing_scans=payload.run_missing_scans,
            api_identity=identity.identity_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@intelligence_router.get(
    "/entities/{entity_type}/{entity_id:path}",
    response_model=NormalizedEntity,
    summary="Look up a tenant-owned resolved entity by type and normalized identifier",
)
async def get_intelligence_entity(
    entity_type: EntityType,
    entity_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
) -> NormalizedEntity:
    _, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        canon_id, _, _ = normalize_entity_value(
            entity_type,
            entity_id.removeprefix(f"{entity_type}:"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    ent = await asyncio.to_thread(repo.get_entity, canon_id, tenant_scope=scope)
    if ent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entity not found for this tenant.")
    return ent


@intelligence_router.get(
    "/graph/{entity_type}/{entity_id:path}",
    response_model=GraphSnapshot,
    summary="Explore bounded relationship graph starting from a specific entity",
)
async def get_intelligence_graph(
    entity_type: EntityType,
    entity_id: str,
    identity: Annotated[ApiIdentity, Depends(require_api_identity)],
    runtime: Annotated[DeltaRuntime, Depends(get_runtime)],
    max_depth: Annotated[int | None, Query(ge=1, le=20)] = None,
    max_nodes: Annotated[int | None, Query(ge=1, le=2000)] = None,
    max_edges: Annotated[int | None, Query(ge=1, le=5000)] = None,
    relationship_type: Annotated[list[RelationshipType] | None, Query()] = None,
    min_confidence: CorrelationConfidence | None = None,
) -> GraphSnapshot:
    svc, repo = _require_m13(runtime)
    scope = make_tenant_scope(api_identity=identity.identity_id)
    try:
        canon_id, _, _ = normalize_entity_value(
            entity_type,
            entity_id.removeprefix(f"{entity_type}:"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    ent = await asyncio.to_thread(repo.get_entity, canon_id, tenant_scope=scope)
    if ent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entity not found for this tenant.")
    return await asyncio.to_thread(
        svc.build_graph_snapshot,
        tenant_scope=scope,
        seed_entity_ids=[canon_id],
        max_depth=max_depth,
        max_nodes=max_nodes,
        max_edges=max_edges,
        relationship_types=relationship_type,
        min_confidence=min_confidence,
    )
