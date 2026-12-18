from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.models import ConfidenceLevel, RiskCategory
from core.vulnerabilities.models import (
    CvssSeverity,
    MatchConfidence,
    PriorityLevel,
)

Ecosystem = Literal["python", "npm", "java", "go", "rust", "php", "dotnet"]
DependencyClassification = Literal["direct", "transitive", "unknown"]
DependencyScope = Literal["production", "development", "optional", "unknown"]
ResolutionStatus = Literal["resolved", "unresolved", "partial", "conflict"]
VulnMatchVerdict = Literal[
    "confirmed_version_match",
    "probable_product_match",
    "possible_technology_match",
    "insufficient_evidence",
    "not_affected",
]
FindingSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ScanStatus = Literal["completed", "partial", "failed"]
DuplicateStatus = Literal["unique", "duplicate_in_scan", "duplicate_across_scans"]


def _utc_required(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _utc_optional(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _utc_required(value)


class DependencyNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(min_length=1, max_length=512)
    ecosystem: Ecosystem
    package_name: str = Field(min_length=1, max_length=256)
    normalized_name: str = Field(min_length=1, max_length=256)
    declared_version: str | None = Field(default=None, max_length=128)
    resolved_version: str | None = Field(default=None, max_length=128)
    version_constraint: str | None = Field(default=None, max_length=128)
    classification: DependencyClassification = "unknown"
    scope: DependencyScope = "unknown"
    optional: bool = False
    indirect: bool = False
    parents: list[str] = Field(default_factory=list)
    dependency_path: list[str] = Field(default_factory=list)
    depth: int = Field(default=1, ge=0)
    source_manifest: str = Field(min_length=1, max_length=1024)
    registry: str | None = Field(default=None, max_length=256)
    registry_url_reference: str | None = Field(default=None, max_length=512)
    integrity_hash: str | None = Field(default=None, max_length=256)
    resolution_status: ResolutionStatus = "partial"
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    evidence: str = Field(min_length=1, max_length=512)
    associated_cves: list[str] = Field(default_factory=list)
    is_duplicate_declaration: bool = False
    has_version_conflict: bool = False
    missing_metadata: list[str] = Field(default_factory=list)


class DependencyEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parent_node_id: str = Field(min_length=1, max_length=512)
    child_node_id: str = Field(min_length=1, max_length=512)
    parent_package: str = Field(min_length=1, max_length=256)
    child_package: str = Field(min_length=1, max_length=256)
    constraint: str | None = Field(default=None, max_length=128)
    source_manifest: str = Field(min_length=1, max_length=1024)
    depth: int = Field(default=1, ge=0)


class LifecycleScriptEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest_path: str = Field(min_length=1, max_length=1024)
    ecosystem: Ecosystem
    hook_name: str = Field(min_length=1, max_length=64)
    script_preview: str = Field(min_length=1, max_length=400)


class DependencyGraphStats(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_nodes: int = Field(default=0, ge=0)
    total_edges: int = Field(default=0, ge=0)
    direct_count: int = Field(default=0, ge=0)
    transitive_count: int = Field(default=0, ge=0)
    unknown_classification_count: int = Field(default=0, ge=0)
    dev_count: int = Field(default=0, ge=0)
    prod_count: int = Field(default=0, ge=0)
    unresolved_count: int = Field(default=0, ge=0)
    duplicate_declaration_count: int = Field(default=0, ge=0)
    conflict_count: int = Field(default=0, ge=0)
    max_depth_reached: int = Field(default=0, ge=0)
    cycles_detected: int = Field(default=0, ge=0)
    node_limit_reached: bool = False
    depth_limit_reached: bool = False
    incomplete_coverage: bool = False
    coverage_notes: list[str] = Field(default_factory=list)
    manifests_detected: list[str] = Field(default_factory=list)
    lockfiles_detected: list[str] = Field(default_factory=list)


class PackageMetadataResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ecosystem: Ecosystem
    package_name: str = Field(min_length=1, max_length=256)
    normalized_name: str = Field(min_length=1, max_length=256)
    exists: bool | None = None
    latest_version: str | None = Field(default=None, max_length=128)
    published_versions_count: int | None = Field(default=None, ge=0)
    latest_published_at: datetime | None = None
    deprecated: bool = False
    deprecation_reason: str | None = Field(default=None, max_length=300)
    repository_url: str | None = Field(default=None, max_length=512)
    homepage_url: str | None = Field(default=None, max_length=512)
    maintainers: list[str] = Field(default_factory=list)
    integrity_summary: str | None = Field(default=None, max_length=256)
    anomalies: list[str] = Field(default_factory=list)
    source_registry: str = Field(min_length=1, max_length=128)
    status: str = Field(min_length=1, max_length=64)
    cached: bool = False
    error_message: str | None = Field(default=None, max_length=300)
    retrieved_at: datetime

    @field_validator("latest_published_at")
    @classmethod
    def _norm_pub(cls, value: datetime | None) -> datetime | None:
        return _utc_optional(value)

    @field_validator("retrieved_at")
    @classmethod
    def _norm_ret(cls, value: datetime) -> datetime:
        return _utc_required(value)


class DependencyVulnerabilityMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(min_length=1, max_length=512)
    ecosystem: Ecosystem
    package_name: str = Field(min_length=1, max_length=256)
    resolved_version: str | None = Field(default=None, max_length=128)
    classification: DependencyClassification
    cve_id: str = Field(min_length=9, max_length=64)
    verdict: VulnMatchVerdict
    match_confidence: MatchConfidence
    cvss_version: str | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_severity: CvssSeverity = "UNKNOWN"
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: float | None = Field(default=None, ge=0.0, le=1.0)
    kev_listed: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    delta_priority_score: int = Field(ge=0, le=100)
    delta_priority_level: PriorityLevel
    match_reason: str = Field(min_length=1, max_length=500)
    remediation: str = Field(min_length=1, max_length=500)
    references: list[str] = Field(default_factory=list)


class SecretIntelFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret_type: str = Field(min_length=1, max_length=64)
    provider: str = Field(min_length=1, max_length=64)
    file_path: str = Field(min_length=1, max_length=1024)
    line_number: int = Field(ge=1)
    rule_id: str = Field(min_length=1, max_length=128)
    severity: FindingSeverity
    confidence: ConfidenceLevel
    masked_evidence: str = Field(min_length=1, max_length=256)
    hmac_fingerprint: str = Field(min_length=8, max_length=128)
    exposure_context: str = Field(min_length=1, max_length=64)
    first_seen_at: datetime
    duplicate_status: DuplicateStatus = "unique"
    duplicate_count: int = Field(default=1, ge=1)
    local_validation: str = Field(min_length=1, max_length=200)
    remediation: str = Field(min_length=1, max_length=500)

    @field_validator("first_seen_at")
    @classmethod
    def _norm_first_seen(cls, value: datetime) -> datetime:
        return _utc_required(value)


class SupplyChainFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=1, max_length=128)
    indicator_type: str = Field(min_length=1, max_length=64)
    package_name: str | None = Field(default=None, max_length=256)
    ecosystem: Ecosystem | None = None
    manifest_path: str | None = Field(default=None, max_length=1024)
    severity: FindingSeverity
    confidence: ConfidenceLevel
    title: str = Field(min_length=1, max_length=256)
    evidence: str = Field(min_length=1, max_length=400)
    explanation: str = Field(min_length=1, max_length=500)
    recommendation: str = Field(min_length=1, max_length=500)


class DependencyScoreBreakdown(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vulnerability_exposure: float = Field(default=0.0, ge=0.0, le=40.0)
    exploit_probability: float = Field(default=0.0, ge=0.0, le=20.0)
    kev_status: float = Field(default=0.0, ge=0.0, le=15.0)
    reachability_importance: float = Field(default=0.0, ge=0.0, le=15.0)
    evidence_confidence: float = Field(default=0.0, ge=0.0, le=10.0)
    score: int = Field(default=0, ge=0, le=100)
    category: RiskCategory = RiskCategory.UNKNOWN
    explanation: str = ""


class SecretScoreBreakdown(BaseModel):
    model_config = ConfigDict(extra="forbid")

    impact_component: float = Field(default=0.0, ge=0.0, le=45.0)
    location_context_component: float = Field(default=0.0, ge=0.0, le=25.0)
    confidence_component: float = Field(default=0.0, ge=0.0, le=15.0)
    duplication_component: float = Field(default=0.0, ge=0.0, le=15.0)
    score: int = Field(default=0, ge=0, le=100)
    category: RiskCategory = RiskCategory.UNKNOWN
    explanation: str = ""


class SupplyChainScoreBreakdown(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identity_anomalies: float = Field(default=0.0, ge=0.0, le=30.0)
    registry_source_inconsistency: float = Field(default=0.0, ge=0.0, le=25.0)
    install_script_behavior: float = Field(default=0.0, ge=0.0, le=25.0)
    metadata_integrity_anomalies: float = Field(default=0.0, ge=0.0, le=10.0)
    evidence_confidence: float = Field(default=0.0, ge=0.0, le=10.0)
    score: int = Field(default=0, ge=0, le=100)
    category: RiskCategory = RiskCategory.UNKNOWN
    explanation: str = ""


class DependencyRiskSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    overall_risk_score: int | None = Field(default=None, ge=0, le=100)
    overall_risk_category: RiskCategory = RiskCategory.UNKNOWN
    confidence: ConfidenceLevel = ConfidenceLevel.LOW
    dependency_breakdown: DependencyScoreBreakdown = Field(
        default_factory=DependencyScoreBreakdown
    )
    secret_breakdown: SecretScoreBreakdown = Field(
        default_factory=SecretScoreBreakdown
    )
    supply_chain_breakdown: SupplyChainScoreBreakdown = Field(
        default_factory=SupplyChainScoreBreakdown
    )
    coverage_notes: list[str] = Field(default_factory=list)
    explanation: str = ""


class ProviderStatusEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider_name: str = Field(min_length=1, max_length=128)
    status: str = Field(min_length=1, max_length=64)
    error_message: str | None = Field(default=None, max_length=300)
    retrieved_at: datetime | None = None

    @field_validator("retrieved_at")
    @classmethod
    def _norm_ret(cls, value: datetime | None) -> datetime | None:
        return _utc_optional(value)


class DependencyIntelReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1, max_length=64)
    submitted_target: str = Field(min_length=1, max_length=2048)
    owner: str = Field(min_length=1, max_length=100)
    repo_name: str = Field(min_length=1, max_length=128)
    full_name: str = Field(min_length=3, max_length=256)
    canonical_url: str
    scan_status: ScanStatus
    graph_stats: DependencyGraphStats = Field(default_factory=DependencyGraphStats)
    nodes: list[DependencyNode] = Field(default_factory=list)
    edges: list[DependencyEdge] = Field(default_factory=list)
    package_metadata: list[PackageMetadataResult] = Field(default_factory=list)
    vulnerabilities: list[DependencyVulnerabilityMatch] = Field(default_factory=list)
    not_affected_checks: list[dict[str, Any]] = Field(default_factory=list)
    secrets: list[SecretIntelFinding] = Field(default_factory=list)
    supply_chain_findings: list[SupplyChainFinding] = Field(default_factory=list)
    risk_summary: DependencyRiskSummary = Field(default_factory=DependencyRiskSummary)
    provider_statuses: list[ProviderStatusEntry] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime

    @field_validator("started_at", "completed_at")
    @classmethod
    def _norm_times(cls, value: datetime) -> datetime:
        return _utc_required(value)
