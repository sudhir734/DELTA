from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.models import RiskCategory

EntityType = Literal[
    "domain",
    "subdomain",
    "ipv4",
    "ipv6",
    "asn",
    "organization",
    "certificate",
    "url",
    "repository",
    "software_package",
    "dependency",
    "cve",
    "secret_finding",
    "technology",
    "investigation",
]

RelationshipType = Literal[
    "RESOLVES_TO",
    "HOSTED_ON",
    "HAS_SUBDOMAIN",
    "HAS_CERTIFICATE",
    "CERTIFICATE_REFERENCES",
    "SHARES_INFRASTRUCTURE",
    "REFERENCES_URL",
    "DISCOVERED_IN_REPOSITORY",
    "DEPENDS_ON",
    "AFFECTED_BY_CVE",
    "CONTAINS_SECRET",
    "USES_TECHNOLOGY",
    "ASSOCIATED_WITH_ORGANIZATION",
    "OBSERVED_WITH",
    "ANALYST_ASSERTED",
]

CorrelationConfidence = Literal["CONFIRMED", "HIGH", "MEDIUM", "LOW", "INSUFFICIENT"]
ObservationKind = Literal["observed", "inferred", "analyst_asserted"]
RelationshipValidity = Literal["active", "stale", "disputed", "retracted"]
InvestigationStatus = Literal["OPEN", "IN_PROGRESS", "REVIEW", "CLOSED", "ARCHIVED"]
InvestigationPriority = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

EvidenceType = Literal[
    "dns_observation",
    "certificate_observation",
    "ip_intelligence",
    "domain_intelligence",
    "discovery_result",
    "cve_finding",
    "repository_finding",
    "dependency_finding",
    "secret_finding",
    "supply_chain_finding",
    "analyst_note",
    "external_reference",
]

TimelineEventType = Literal[
    "entity_first_observed",
    "entity_last_observed",
    "dns_observation",
    "certificate_observation",
    "subdomain_discovered",
    "url_discovered",
    "cve_matched",
    "repository_finding",
    "dependency_observed",
    "secret_exposure",
    "supply_chain_indicator",
    "risk_assessed",
    "analyst_note_added",
    "evidence_added",
    "status_changed",
]


def _utc_required(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _utc_optional(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _utc_required(value)


class NormalizedEntity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_id: str = Field(min_length=3, max_length=512)
    entity_type: EntityType
    display_value: str = Field(min_length=1, max_length=512)
    normalized_value: str = Field(min_length=1, max_length=512)
    first_seen_at: datetime
    last_seen_at: datetime
    source_references: list[str] = Field(default_factory=list)
    confidence: CorrelationConfidence = "MEDIUM"
    tenant_scope: str = Field(min_length=3, max_length=140)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def _norm_ts(cls, value: datetime) -> datetime:
        return _utc_required(value)


class EntityAlias(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_id: str = Field(min_length=3, max_length=512)
    alias_value: str = Field(min_length=1, max_length=512)
    source_subsystem: str = Field(min_length=1, max_length=64)
    evidence_ref: str = Field(min_length=1, max_length=256)
    confidence: CorrelationConfidence = "HIGH"
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def _norm_created(cls, value: datetime) -> datetime:
        return _utc_required(value)


class EntityRelationship(BaseModel):
    model_config = ConfigDict(extra="forbid")

    relationship_id: str = Field(min_length=4, max_length=128)
    source_entity_id: str = Field(min_length=3, max_length=512)
    target_entity_id: str = Field(min_length=3, max_length=512)
    relationship_type: RelationshipType
    observation_kind: ObservationKind = "observed"
    evidence_ref: str = Field(min_length=1, max_length=256)
    source_subsystem: str = Field(min_length=1, max_length=64)
    confidence: CorrelationConfidence = "MEDIUM"
    first_observed_at: datetime
    last_observed_at: datetime
    validity_status: RelationshipValidity = "active"
    explanation: str = Field(min_length=1, max_length=500)

    @field_validator("first_observed_at", "last_observed_at")
    @classmethod
    def _norm_obs(cls, value: datetime) -> datetime:
        return _utc_required(value)


class CorrelationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    correlation_id: str = Field(min_length=4, max_length=128)
    investigation_id: str | None = Field(default=None, max_length=64)
    rule_id: str = Field(min_length=2, max_length=128)
    source_entity_ids: list[str] = Field(default_factory=list)
    target_entity_ids: list[str] = Field(default_factory=list)
    evidence: str = Field(min_length=1, max_length=500)
    confidence: CorrelationConfidence
    explanation: str = Field(min_length=1, max_length=500)
    source_timestamps: list[str] = Field(default_factory=list)
    correlated_at: datetime

    @field_validator("correlated_at")
    @classmethod
    def _norm_corr(cls, value: datetime) -> datetime:
        return _utc_required(value)


class GraphSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seed_entity_ids: list[str] = Field(default_factory=list)
    nodes: list[NormalizedEntity] = Field(default_factory=list)
    edges: list[EntityRelationship] = Field(default_factory=list)
    max_depth: int = Field(default=5, ge=1, le=20)
    max_nodes: int = Field(default=500, ge=1, le=2000)
    max_edges: int = Field(default=1500, ge=1, le=5000)
    depth_reached: int = Field(default=0, ge=0)
    cycles_detected: int = Field(default=0, ge=0)
    truncated: bool = False
    truncation_reasons: list[str] = Field(default_factory=list)


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=4, max_length=64)
    investigation_id: str = Field(min_length=1, max_length=64)
    entity_id: str | None = Field(default=None, max_length=512)
    evidence_type: EvidenceType
    source_subsystem: str = Field(min_length=1, max_length=64)
    source_record_ref: str = Field(min_length=1, max_length=256)
    observed_at: datetime
    collected_at: datetime
    confidence: CorrelationConfidence = "MEDIUM"
    integrity_hash: str = Field(min_length=16, max_length=128)
    summary: str = Field(min_length=1, max_length=500)
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("observed_at", "collected_at")
    @classmethod
    def _norm_ev_ts(cls, value: datetime) -> datetime:
        return _utc_required(value)


class TimelineEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=4, max_length=64)
    investigation_id: str = Field(min_length=1, max_length=64)
    entity_id: str | None = Field(default=None, max_length=512)
    event_type: TimelineEventType
    source_subsystem: str = Field(min_length=1, max_length=64)
    evidence_ref: str | None = Field(default=None, max_length=256)
    event_time: datetime
    ingested_at: datetime
    summary: str = Field(min_length=1, max_length=500)
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_time", "ingested_at")
    @classmethod
    def _norm_tl_ts(cls, value: datetime) -> datetime:
        return _utc_required(value)


class AnalystNote(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note_id: str = Field(min_length=4, max_length=64)
    investigation_id: str = Field(min_length=1, max_length=64)
    author_label: str = Field(min_length=1, max_length=128)
    content: str = Field(min_length=1, max_length=4000)
    entity_id: str | None = Field(default=None, max_length=512)
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def _norm_note_ts(cls, value: datetime) -> datetime:
        return _utc_required(value)


class UnifiedRiskDimension(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dimension: str = Field(min_length=1, max_length=64)
    weight: float = Field(ge=0.0, le=1.0)
    score: int | None = Field(default=None, ge=0, le=100)
    available: bool = False
    source_subsystems: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    explanation: str = ""


class UnifiedRiskAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: str = Field(min_length=4, max_length=64)
    investigation_id: str = Field(min_length=1, max_length=64)
    overall_risk_score: int | None = Field(default=None, ge=0, le=100)
    overall_risk_category: RiskCategory = RiskCategory.UNKNOWN
    confidence: CorrelationConfidence = "INSUFFICIENT"
    dimensions: list[UnifiedRiskDimension] = Field(default_factory=list)
    official_cvss_max: float | None = Field(default=None, ge=0.0, le=10.0)
    official_epss_max: float | None = Field(default=None, ge=0.0, le=1.0)
    kev_match_count: int = Field(default=0, ge=0)
    missing_intelligence: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    explanation: str = ""
    assessed_at: datetime

    @field_validator("assessed_at")
    @classmethod
    def _norm_risk_ts(cls, value: datetime) -> datetime:
        return _utc_required(value)


class InvestigationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    owner_label: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    description: str = ""
    status: InvestigationStatus = "OPEN"
    priority: InvestigationPriority = "MEDIUM"
    overall_risk_score: int | None = Field(default=None, ge=0, le=100)
    overall_risk_category: RiskCategory = RiskCategory.UNKNOWN
    entity_count: int = Field(default=0, ge=0)
    evidence_count: int = Field(default=0, ge=0)
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at")
    @classmethod
    def _norm_inv_ts(cls, value: datetime) -> datetime:
        return _utc_required(value)


class InvestigationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation: InvestigationRecord
    entities: list[NormalizedEntity] = Field(default_factory=list)
    aliases: list[EntityAlias] = Field(default_factory=list)
    graph: GraphSnapshot = Field(default_factory=GraphSnapshot)
    correlations: list[CorrelationResult] = Field(default_factory=list)
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    notes: list[AnalystNote] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    risk_assessment: UnifiedRiskAssessment | None = None
    generated_at: datetime

    @field_validator("generated_at")
    @classmethod
    def _norm_gen_ts(cls, value: datetime) -> datetime:
        return _utc_required(value)
