import re
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

MatchConfidence = Literal[
    "confirmed_version_match",
    "probable_product_match",
    "possible_technology_match",
    "insufficient_evidence",
]
CvssSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]
PriorityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
AssetImportance = Literal["critical", "high", "medium", "low"]
AssessmentStatus = Literal["completed", "partial", "failed"]


def normalize_cve_id(raw: str) -> str:
    """Validate and canonicalize a CVE identifier (e.g., CVE-2024-3400)."""
    if not isinstance(raw, str):
        raise TypeError("CVE identifier must be a string.")
    cleaned = raw.strip().upper()
    if not _CVE_RE.fullmatch(cleaned):
        raise ValueError("Invalid CVE identifier format. Expected CVE-YYYY-NNNN+.")
    return cleaned


def _utc_required(value: datetime) -> datetime:
    return (
        value.replace(tzinfo=UTC)
        if value.tzinfo is None
        else value.astimezone(UTC)
    )


def _utc_optional(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _utc_required(value)


class CvssMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str | None = None
    score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: CvssSeverity = "UNKNOWN"
    vector_string: str | None = None
    attack_vector: str | None = None
    attack_complexity: str | None = None
    privileges_required: str | None = None
    user_interaction: str | None = None
    confidentiality_impact: str | None = None
    integrity_impact: str | None = None
    availability_impact: str | None = None
    source: str | None = None


class EpssMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    percentile: float | None = Field(default=None, ge=0.0, le=1.0)
    date: str | None = None
    source: str | None = None


class KevEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    listed: bool = False
    vendor_project: str | None = None
    product: str | None = None
    date_added: str | None = None
    due_date: str | None = None
    required_action: str | None = None
    known_ransomware: str | None = None
    notes: str | None = None
    source: str | None = None


class AffectedRange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vendor: str | None = None
    product: str | None = None
    exact_version: str | None = None
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    cpe_criteria: str | None = None
    raw_version_text: str | None = None


class CveRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve_id: str = Field(min_length=9)
    description: str | None = None
    affected_vendors: list[str] = Field(default_factory=list)
    affected_products: list[str] = Field(default_factory=list)
    affected_ranges: list[AffectedRange] = Field(default_factory=list)
    cvss: CvssMetrics = Field(default_factory=CvssMetrics)
    epss: EpssMetrics = Field(default_factory=EpssMetrics)
    kev: KevEntry = Field(default_factory=KevEntry)
    cwes: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    remediation: str | None = None
    published_at: datetime | None = None
    last_modified_at: datetime | None = None
    sources: list[str] = Field(default_factory=list)
    retrieved_at: datetime

    @field_validator("published_at", "last_modified_at")
    @classmethod
    def _norm_opt_dates(cls, value: datetime | None) -> datetime | None:
        return _utc_optional(value)

    @field_validator("retrieved_at")
    @classmethod
    def _norm_retrieved(cls, value: datetime) -> datetime:
        return _utc_required(value)


class SoftwareObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_identifier: str = Field(min_length=1, max_length=512)
    vendor: str | None = Field(default=None, max_length=128)
    product: str = Field(min_length=1, max_length=128)
    version: str | None = Field(default=None, max_length=64)
    evidence_source: str = Field(min_length=1, max_length=128)
    evidence_detail: str | None = Field(default=None, max_length=512)
    asset_importance: AssetImportance = "medium"


class PriorityBreakdown(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cvss_component: float = Field(ge=0.0, le=40.0)
    epss_component: float = Field(ge=0.0, le=25.0)
    kev_component: float = Field(ge=0.0, le=20.0)
    asset_importance_component: float = Field(ge=0.0, le=10.0)
    delta_context_component: float = Field(ge=0.0, le=5.0)
    confidence_multiplier: float = Field(ge=0.0, le=1.0)
    raw_total: float = Field(ge=0.0, le=100.0)
    delta_priority_score: int = Field(ge=0, le=100)
    delta_priority_level: PriorityLevel
    explanation: str


class VulnerabilityFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve: CveRecord
    asset_identifier: str = Field(min_length=1)
    software: SoftwareObservation
    match_confidence: MatchConfidence
    match_reason: str
    priority: PriorityBreakdown


class VulnerabilityProviderStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider_name: str
    status: str
    cached: bool = False
    retrieved_at: datetime | None = None
    error_message: str | None = None

    @field_validator("retrieved_at")
    @classmethod
    def _norm_prov_dt(cls, value: datetime | None) -> datetime | None:
        return _utc_optional(value)


class VulnerabilityAssessmentReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: str = Field(min_length=1)
    target: str = Field(min_length=1, max_length=2048)
    assessment_status: AssessmentStatus
    software_observations: list[SoftwareObservation] = Field(default_factory=list)
    findings: list[VulnerabilityFinding] = Field(default_factory=list)
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    priority_distribution: dict[str, int] = Field(default_factory=dict)
    kev_match_count: int = Field(default=0, ge=0)
    highest_priority_score: int | None = Field(default=None, ge=0, le=100)
    provider_statuses: list[VulnerabilityProviderStatus] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime
    limitations: str = (
        "DELTA never fabricates missing versions, CVSS scores, or EPSS values, and never "
        "exploits targets. Matches without explicit version confirmation require manual verification."
    )

    @field_validator("started_at", "completed_at")
    @classmethod
    def _norm_bounds(cls, value: datetime) -> datetime:
        return _utc_required(value)
