from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

AssetType = Literal[
    "domain",
    "subdomain",
    "ipv4",
    "ipv6",
    "asn",
    "url",
    "repository",
    "software_package",
    "organization",
]
AssetImportance = Literal["critical", "high", "medium", "low"]
MonitoringStatus = Literal["active", "disabled", "paused", "pending_verification"]
OwnershipStatus = Literal["verified", "declared", "unverified"]
AssetRunStatus = Literal["never_run", "completed", "partial", "failed", "running"]
ProfileTier = Literal["BASIC", "STANDARD", "ADVANCED", "CUSTOM"]
MonitoringModule = Literal[
    "m8_domain_ip",
    "m9_discovery",
    "m10_vulnerabilities",
    "m11_repo",
    "m12_dependencies",
    "m12_secrets",
    "m13_correlation",
]
SensitivityLevel = Literal["low", "medium", "high"]
AlertSeverity = Literal["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
AlertStatus = Literal["OPEN", "ACKNOWLEDGED", "RESOLVED", "SUPPRESSED", "ESCALATED"]
DeliveryStatus = Literal["pending", "delivered", "suppressed", "failed"]
DeliveryChannel = Literal["telegram", "n8n", "api", "internal"]
JobStatus = Literal["PENDING", "RUNNING", "COMPLETED", "PARTIAL", "FAILED", "CANCELLED"]
TriggerType = Literal["scheduled", "manual", "hunt", "recovery"]
ExecutionStatus = Literal["COMPLETED", "PARTIAL", "FAILED", "CANCELLED"]
ChangeStatus = Literal["NEW", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE"]
DetectionKind = Literal["rule_match", "anomaly"]
CorrelationConfidence = Literal["CONFIRMED", "HIGH", "MEDIUM", "LOW", "INSUFFICIENT"]


def _utc_req(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _utc_opt(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _utc_req(value)


class MonitoringProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_id: str = Field(min_length=1, max_length=128)
    tenant_scope: str = Field(min_length=3, max_length=140)
    name: str = Field(min_length=1, max_length=128)
    tier: ProfileTier
    modules: list[MonitoringModule] = Field(min_length=1, max_length=10)
    interval_hours: int = Field(ge=1, le=720)
    max_duration_seconds: int = Field(default=300, ge=10, le=3600)
    max_provider_requests: int = Field(default=25, ge=1, le=200)
    sensitivity: SensitivityLevel = "medium"
    alert_threshold: AlertSeverity = "LOW"
    max_retries: int = Field(default=3, ge=0, le=10)
    is_builtin: bool = False
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at")
    @classmethod
    def norm_profile_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class MonitoredAsset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    owner_label: str = Field(min_length=1, max_length=128)
    asset_type: AssetType
    normalized_identifier: str = Field(min_length=1, max_length=512)
    display_name: str = Field(min_length=1, max_length=512)
    description: str = Field(default="", max_length=1000)
    importance: AssetImportance = "medium"
    monitoring_status: MonitoringStatus = "active"
    ownership_status: OwnershipStatus = "declared"
    ownership_evidence: str = Field(default="", max_length=500)
    profile_id: str = Field(min_length=1, max_length=128)
    interval_hours: int = Field(default=24, ge=1, le=720)
    next_run_at: datetime | None = None
    last_attempted_at: datetime | None = None
    last_succeeded_at: datetime | None = None
    last_status: AssetRunStatus = "never_run"
    last_risk_category: str = "UNKNOWN"
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at")
    @classmethod
    def norm_asset_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)

    @field_validator("next_run_at", "last_attempted_at", "last_succeeded_at")
    @classmethod
    def norm_asset_opt_dt(cls, v: datetime | None) -> datetime | None:
        return _utc_opt(v)


class MonitoringJob(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    asset_id: str = Field(min_length=1, max_length=64)
    profile_id: str = Field(min_length=1, max_length=128)
    trigger_type: TriggerType
    status: JobStatus
    lock_token: str | None = None
    worker_id: str | None = None
    lease_expires_at: datetime | None = None
    attempt_count: int = Field(default=0, ge=0)
    max_retries: int = Field(default=3, ge=0, le=10)
    scheduled_for: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_message: str | None = None
    created_at: datetime

    @field_validator("scheduled_for", "created_at")
    @classmethod
    def norm_job_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)

    @field_validator("lease_expires_at", "started_at", "completed_at")
    @classmethod
    def norm_job_opt_dt(cls, v: datetime | None) -> datetime | None:
        return _utc_opt(v)


class MonitoringExecution(BaseModel):
    model_config = ConfigDict(extra="forbid")

    execution_id: str = Field(min_length=1, max_length=64)
    job_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    asset_id: str = Field(min_length=1, max_length=64)
    status: ExecutionStatus
    duration_ms: int = Field(ge=0)
    provider_requests_used: int = Field(default=0, ge=0)
    changes_detected: int = Field(default=0, ge=0)
    detections_triggered: int = Field(default=0, ge=0)
    alerts_created: int = Field(default=0, ge=0)
    provider_statuses: dict[str, str] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime

    @field_validator("started_at", "completed_at")
    @classmethod
    def norm_exec_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class BaselineSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dns_records: dict[str, list[str]] = Field(default_factory=dict)
    resolved_ips: list[str] = Field(default_factory=list)
    asns: list[str] = Field(default_factory=list)
    certificate_fingerprint: str | None = None
    certificate_issuer: str | None = None
    certificate_not_after: str | None = None
    certificate_sans: list[str] = Field(default_factory=list)
    subdomains: list[str] = Field(default_factory=list)
    public_urls: list[str] = Field(default_factory=list)
    js_endpoints: list[str] = Field(default_factory=list)
    vulnerabilities: dict[str, dict[str, Any]] = Field(default_factory=dict)
    repo_default_branch: str | None = None
    repo_archived: bool | None = None
    repo_visibility: str | None = None
    repo_manifests: list[str] = Field(default_factory=list)
    repo_finding_ids: list[str] = Field(default_factory=list)
    repo_file_hashes: dict[str, str] = Field(default_factory=dict)
    dependencies: dict[str, str] = Field(default_factory=dict)
    deprecated_packages: list[str] = Field(default_factory=list)
    supply_chain_finding_ids: list[str] = Field(default_factory=list)
    secret_fingerprints: dict[str, dict[str, str]] = Field(default_factory=dict)
    relationship_keys: list[str] = Field(default_factory=list)
    available_subsystems: list[str] = Field(default_factory=list)


class AssetBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baseline_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    asset_id: str = Field(min_length=1, max_length=64)
    version: int = Field(ge=1)
    snapshot_hash: str = Field(min_length=16, max_length=128)
    snapshot: BaselineSnapshot
    source_refs: dict[str, str] = Field(default_factory=dict)
    is_current: bool = True
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def norm_base_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class AssetObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    asset_id: str = Field(min_length=1, max_length=64)
    execution_id: str | None = None
    source_subsystem: str = Field(min_length=2, max_length=16)
    source_record_ref: str = Field(min_length=1, max_length=256)
    observation_type: str = Field(min_length=1, max_length=64)
    confidence: CorrelationConfidence = "HIGH"
    payload: dict[str, Any] = Field(default_factory=dict)
    observed_at: datetime

    @field_validator("observed_at")
    @classmethod
    def norm_obs_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class AssetChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    change_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    asset_id: str = Field(min_length=1, max_length=64)
    execution_id: str | None = None
    baseline_from_version: int | None = None
    baseline_to_version: int | None = None
    change_type: str = Field(min_length=1, max_length=64)
    source_subsystem: str = Field(min_length=2, max_length=16)
    evidence_ref: str = Field(min_length=1, max_length=256)
    previous_summary: str = Field(default="", max_length=500)
    new_summary: str = Field(default="", max_length=500)
    confidence: CorrelationConfidence = "HIGH"
    severity: AlertSeverity = "LOW"
    change_status: ChangeStatus = "NEW"
    first_observed_at: datetime
    detected_at: datetime

    @field_validator("first_observed_at", "detected_at")
    @classmethod
    def norm_chg_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class ThreatHuntingRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=1000)
    category: str = Field(min_length=1, max_length=64)
    severity: AlertSeverity
    enabled: bool = True
    rule_version: int = Field(default=1, ge=1)
    min_confidence: CorrelationConfidence = "MEDIUM"
    conditions: dict[str, Any] = Field(default_factory=dict)
    data_sources: list[str] = Field(default_factory=list)
    recommended_action: str = Field(min_length=1, max_length=500)
    is_builtin: bool = False
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at")
    @classmethod
    def norm_rule_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class ThreatDetection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detection_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    asset_id: str | None = None
    execution_id: str | None = None
    hunt_id: str | None = None
    detection_kind: DetectionKind
    rule_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    category: str = Field(min_length=1, max_length=64)
    severity: AlertSeverity
    confidence: CorrelationConfidence
    explanation: str = Field(min_length=1, max_length=1000)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    recommended_action: str = Field(min_length=1, max_length=500)
    dedup_key: str = Field(min_length=1, max_length=256)
    detected_at: datetime

    @field_validator("detected_at")
    @classmethod
    def norm_det_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class MonitoringAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    asset_id: str | None = None
    detection_id: str | None = None
    dedup_key: str = Field(min_length=1, max_length=256)
    severity: AlertSeverity
    priority_score: int = Field(ge=0, le=100)
    status: AlertStatus = "OPEN"
    title: str = Field(min_length=1, max_length=256)
    description: str = Field(min_length=1, max_length=1000)
    evidence_refs: list[str] = Field(default_factory=list)
    recommended_action: str = Field(min_length=1, max_length=500)
    occurrence_count: int = Field(default=1, ge=1)
    cooldown_until: datetime | None = None
    delivery_status: DeliveryStatus = "pending"
    investigation_id: str | None = None
    acknowledged_by: str | None = None
    acknowledged_at: datetime | None = None
    resolved_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at")
    @classmethod
    def norm_alert_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)

    @field_validator("cooldown_until", "acknowledged_at", "resolved_at")
    @classmethod
    def norm_alert_opt_dt(cls, v: datetime | None) -> datetime | None:
        return _utc_opt(v)


class AlertDeliveryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    delivery_id: str = Field(min_length=1, max_length=64)
    alert_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    channel: DeliveryChannel
    status: Literal["delivered", "suppressed", "failed"]
    detail: str = Field(default="", max_length=500)
    delivered_at: datetime

    @field_validator("delivered_at")
    @classmethod
    def norm_deliv_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class HuntRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hunt_id: str = Field(min_length=1, max_length=64)
    tenant_scope: str = Field(min_length=3, max_length=140)
    target: str = Field(min_length=1, max_length=512)
    asset_id: str | None = None
    rules_evaluated: int = Field(ge=0)
    detections: list[ThreatDetection] = Field(default_factory=list)
    anomalies: list[ThreatDetection] = Field(default_factory=list)
    alerts_created: list[MonitoringAlert] = Field(default_factory=list)
    investigation_id: str | None = None
    status: Literal["completed", "partial", "failed"] = "completed"
    executed_at: datetime

    @field_validator("executed_at")
    @classmethod
    def norm_hunt_dt(cls, v: datetime) -> datetime:
        return _utc_req(v)


class MonitoringRunOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job: MonitoringJob
    execution: MonitoringExecution
    baseline: AssetBaseline | None = None
    changes: list[AssetChange] = Field(default_factory=list)
    detections: list[ThreatDetection] = Field(default_factory=list)
    anomalies: list[ThreatDetection] = Field(default_factory=list)
    alerts: list[MonitoringAlert] = Field(default_factory=list)
    investigation_id: str | None = None


class MonitoringDashboardSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_assets: int = Field(ge=0)
    active_assets: int = Field(ge=0)
    disabled_assets: int = Field(ge=0)
    running_jobs: int = Field(ge=0)
    failed_jobs: int = Field(ge=0)
    total_changes_recent: int = Field(ge=0)
    open_alerts: int = Field(ge=0)
    critical_alerts: int = Field(ge=0)
    high_alerts: int = Field(ge=0)
    total_detections: int = Field(ge=0)
    active_rules: int = Field(ge=0)
    monitoring_health: Literal["healthy", "degraded", "idle"] = "idle"
    recent_changes: list[AssetChange] = Field(default_factory=list)
    recent_alerts: list[MonitoringAlert] = Field(default_factory=list)
    recent_executions: list[MonitoringExecution] = Field(default_factory=list)
    change_trend: list[dict[str, Any]] = Field(default_factory=list)
    alert_severity_breakdown: dict[str, int] = Field(default_factory=dict)
