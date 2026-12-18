from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

TargetType = Literal["url", "domain", "ip"]


class ProviderStatus(StrEnum):
    SUCCESS = "SUCCESS"
    NOT_FOUND = "NOT_FOUND"
    RATE_LIMITED = "RATE_LIMITED"
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    NOT_CONFIGURED = "NOT_CONFIGURED"


class RiskCategory(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class ConfidenceLevel(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ProviderResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider_name: str = Field(min_length=1)
    target: str = Field(min_length=1)
    target_type: TargetType
    provider_status: ProviderStatus
    malicious: int | None = Field(default=None, ge=0)
    suspicious: int | None = Field(default=None, ge=0)
    harmless: int | None = Field(default=None, ge=0)
    undetected: int | None = Field(default=None, ge=0)
    timeout: int | None = Field(default=None, ge=0)
    reputation: int | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    last_analysis_date: datetime | None = None
    error_message: str | None = None

    @field_validator("last_analysis_date")
    @classmethod
    def normalize_analysis_date(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value


class RiskAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_score: int | None = Field(default=None, ge=0, le=100)
    category: RiskCategory
    confidence: ConfidenceLevel
    reasons: list[str]
    evidence_summary: str
    missing_sources: list[str]


class AnalysisResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1)
    scan_time: datetime
    target: str = Field(min_length=1)
    target_type: TargetType
    provider_results: list[ProviderResult]
    assessment: RiskAssessment


class AnalysisResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analysis: AnalysisResult
    telegram_report: str


ProviderEventType = Literal[
    "quota_warning",
    "quota_exhausted",
    "provider_rate_limited",
    "provider_unavailable",
    "provider_recovered",
]


class ProviderHealthEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_type: ProviderEventType
    provider_name: str = Field(min_length=1, max_length=100)
    occurred_at: datetime
    used: int | None = Field(default=None, ge=0)
    limit: int | None = Field(default=None, ge=0)
    remaining: int | None = Field(default=None, ge=0)
    retry_after_seconds: float | None = Field(default=None, ge=0)
    correlation_id: str = Field(min_length=1, max_length=128)
    diagnostic_message: str = Field(min_length=1, max_length=500)

    @field_validator("occurred_at")
    @classmethod
    def normalize_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


SecurityEventType = Literal[
    "auth_failure",
    "rate_limit_exceeded",
    "ssrf_blocked",
    "oversized_payload",
]


class SecurityEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_type: SecurityEventType
    occurred_at: datetime
    source: Literal["api", "telegram"]
    endpoint: str = Field(min_length=1, max_length=128)
    status_code: int = Field(ge=400, le=599)
    identity_id: str | None = Field(default=None, max_length=128)
    client_ip_hash: str | None = Field(default=None, max_length=64)
    correlation_id: str = Field(min_length=1, max_length=128)
    diagnostic_message: str = Field(min_length=1, max_length=500)

    @field_validator("occurred_at")
    @classmethod
    def normalize_security_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class DomainIntelEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1, max_length=64)
    submitted_target: str = Field(min_length=1, max_length=2048)
    normalized_target: str = Field(min_length=1, max_length=2048)
    target_type: TargetType
    resolved_ips: list[str] = Field(default_factory=list)
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_category: RiskCategory
    confidence: ConfidenceLevel
    dns_status: str = Field(min_length=1, max_length=64)
    rdap_status: str = Field(min_length=1, max_length=64)
    tls_status: str = Field(min_length=1, max_length=64)
    missing_or_unavailable: list[str] = Field(default_factory=list)
    correlation_id: str = Field(min_length=1, max_length=128)
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_domain_intel_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class DiscoveryEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discovery_id: str = Field(min_length=1, max_length=64)
    submitted_target: str = Field(min_length=1, max_length=2048)
    root_domain: str = Field(min_length=1, max_length=253)
    discovery_status: Literal["completed", "partial", "failed"]
    subdomain_count: int = Field(ge=0)
    url_count: int = Field(ge=0)
    endpoint_count: int = Field(ge=0)
    failed_providers: list[str] = Field(default_factory=list)
    correlation_id: str = Field(min_length=1, max_length=128)
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_discovery_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class VulnerabilityEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=2048)
    assessment_status: Literal["completed", "partial", "failed"]
    finding_count: int = Field(ge=0)
    kev_match_count: int = Field(ge=0)
    highest_priority_score: int | None = Field(default=None, ge=0, le=100)
    high_priority_cves: list[str] = Field(default_factory=list)
    failed_providers: list[str] = Field(default_factory=list)
    correlation_id: str = Field(min_length=1, max_length=128)
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_vuln_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class RepoScanEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1, max_length=64)
    repository: str = Field(min_length=3, max_length=256)
    scan_status: Literal["completed", "partial", "failed"]
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_category: RiskCategory
    finding_count: int = Field(ge=0)
    secret_count: int = Field(ge=0)
    dependency_count: int = Field(ge=0)
    failed_providers: list[str] = Field(default_factory=list)
    correlation_id: str = Field(min_length=1, max_length=128)
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_repo_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class DependencyIntelEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1, max_length=64)
    repository: str = Field(min_length=3, max_length=256)
    scan_status: Literal["completed", "partial", "failed"]
    overall_risk_score: int | None = Field(default=None, ge=0, le=100)
    overall_risk_category: RiskCategory
    dependency_risk_score: int | None = Field(default=None, ge=0, le=100)
    secret_exposure_score: int | None = Field(default=None, ge=0, le=100)
    supply_chain_score: int | None = Field(default=None, ge=0, le=100)
    direct_count: int = Field(ge=0)
    transitive_count: int = Field(ge=0)
    vulnerable_count: int = Field(ge=0)
    kev_match_count: int = Field(ge=0)
    secret_count: int = Field(ge=0)
    supply_chain_finding_count: int = Field(ge=0)
    failed_providers: list[str] = Field(default_factory=list)
    correlation_id: str = Field(min_length=1, max_length=128)
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_deps_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class InvestigationEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    status: str = Field(min_length=1, max_length=32)
    priority: str = Field(min_length=1, max_length=32)
    overall_risk_score: int | None = Field(default=None, ge=0, le=100)
    overall_risk_category: RiskCategory
    entity_count: int = Field(ge=0)
    evidence_count: int = Field(ge=0)
    correlation_id: str = Field(min_length=1, max_length=128)
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_investigation_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class MonitoringEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_type: Literal[
        "monitoring_execution_completed",
        "asset_change_detected",
        "threat_detection_triggered",
        "monitoring_alert_created",
    ]
    asset_id: str | None = Field(default=None, max_length=64)
    target: str = Field(min_length=1, max_length=512)
    job_id: str | None = Field(default=None, max_length=64)
    execution_status: str = Field(default="COMPLETED", max_length=32)
    changes_count: int = Field(default=0, ge=0)
    detections_count: int = Field(default=0, ge=0)
    alerts_count: int = Field(default=0, ge=0)
    highest_severity: str = Field(default="INFORMATIONAL", max_length=32)
    alert_ids: list[str] = Field(default_factory=list)
    investigation_id: str | None = Field(default=None, max_length=64)
    summary: str = Field(default="", max_length=500)
    correlation_id: str = Field(min_length=1, max_length=128)
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def normalize_monitoring_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
