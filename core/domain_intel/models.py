from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.models import ConfidenceLevel, ProviderResult, RiskCategory, TargetType


class IntelLookupStatus(StrEnum):
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    NO_RECORD = "NO_RECORD"
    NOT_FOUND = "NOT_FOUND"
    UNAVAILABLE = "UNAVAILABLE"
    TIMEOUT = "TIMEOUT"
    RESOLVER_ERROR = "RESOLVER_ERROR"
    RATE_LIMITED = "RATE_LIMITED"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_AUTHORIZED = "NOT_AUTHORIZED"
    BLOCKED_SSRF = "BLOCKED_SSRF"
    DISABLED = "DISABLED"


DnsRecordType = Literal["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR"]


class DnsRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_type: DnsRecordType
    name: str = Field(min_length=1)
    value: str = Field(min_length=1)
    ttl: int | None = Field(default=None, ge=0)
    priority: int | None = Field(default=None, ge=0)


class DnsIntelligence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IntelLookupStatus
    records: list[DnsRecord] = Field(default_factory=list)
    resolved_ipv4: list[str] = Field(default_factory=list)
    resolved_ipv6: list[str] = Field(default_factory=list)
    record_statuses: dict[str, IntelLookupStatus] = Field(default_factory=dict)
    source: str
    retrieved_at: datetime
    error_message: str | None = None

    @field_validator("retrieved_at")
    @classmethod
    def _utc_retrieved(cls, value: datetime) -> datetime:
        return (
            value.replace(tzinfo=UTC)
            if value.tzinfo is None
            else value.astimezone(UTC)
        )


class IpIntelligence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip_address: str = Field(min_length=1)
    ip_version: Literal[4, 6]
    ip_type: Literal["public", "private", "reserved"]
    asn: str | None = None
    as_org: str | None = None
    network_prefix: str | None = None
    isp_org: str | None = None
    country: str | None = None
    region: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    reverse_dns: list[str] = Field(default_factory=list)
    threat_results: list[ProviderResult] = Field(default_factory=list)
    status: IntelLookupStatus
    source: str
    retrieved_at: datetime
    location_disclaimer: str = (
        "Geolocation reflects approximate IP registry metadata and does not "
        "prove the physical location of the server or domain owner."
    )
    error_message: str | None = None

    @field_validator("retrieved_at")
    @classmethod
    def _utc_retrieved(cls, value: datetime) -> datetime:
        return (
            value.replace(tzinfo=UTC)
            if value.tzinfo is None
            else value.astimezone(UTC)
        )


class RdapIntelligence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IntelLookupStatus
    domain: str | None = None
    registrar: str | None = None
    registration_date: datetime | None = None
    updated_date: datetime | None = None
    expiration_date: datetime | None = None
    domain_status: list[str] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)
    registrant: str | None = None
    privacy_protected: bool = False
    rdap_source: str | None = None
    retrieved_at: datetime
    error_message: str | None = None

    @field_validator(
        "retrieved_at",
        "registration_date",
        "updated_date",
        "expiration_date",
    )
    @classmethod
    def _utc_dates(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return (
            value.replace(tzinfo=UTC)
            if value.tzinfo is None
            else value.astimezone(UTC)
        )


class TlsIntelligence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IntelLookupStatus
    authorized: bool = False
    verified: bool | None = None
    host: str | None = None
    connected_ip: str | None = None
    port: int = Field(default=443, ge=1, le=65535)
    subject: str | None = None
    issuer: str | None = None
    san_names: list[str] = Field(default_factory=list)
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    expired: bool | None = None
    nearing_expiration: bool | None = None
    hostname_mismatch: bool | None = None
    chain_valid: bool | None = None
    fingerprint_sha256: str | None = None
    signature_algorithm: str | None = None
    tls_version: str | None = None
    chain_subjects: list[str] = Field(default_factory=list)
    ct_scts_present: bool | None = None
    source: str = "TLS-Inspector"
    retrieved_at: datetime
    error_message: str | None = None

    @field_validator("retrieved_at", "valid_from", "valid_until")
    @classmethod
    def _utc_tls_dates(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return (
            value.replace(tzinfo=UTC)
            if value.tzinfo is None
            else value.astimezone(UTC)
        )


class CorrelationFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    relation_type: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    sources: list[str] = Field(default_factory=list)


class CategorizedFindings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmed_malicious: list[str] = Field(default_factory=list)
    suspicious: list[str] = Field(default_factory=list)
    potential_issues: list[str] = Field(default_factory=list)
    informational: list[str] = Field(default_factory=list)
    unavailable: list[str] = Field(default_factory=list)


class DomainIntelReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1)
    submitted_target: str = Field(min_length=1)
    normalized_target: str = Field(min_length=1)
    target_type: TargetType
    scan_status: Literal["completed", "partial", "failed"] | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    dns: DnsIntelligence
    ip_intelligence: list[IpIntelligence] = Field(default_factory=list)
    rdap: RdapIntelligence
    tls: TlsIntelligence
    correlations: list[CorrelationFinding] = Field(default_factory=list)
    correlation_disclaimer: str = (
        "Shared IP addresses, ASNs, nameservers, or TLS certificates do not "
        "prove that separate domains are operated by the same organization."
    )
    threat_intelligence: list[ProviderResult] = Field(default_factory=list)
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_category: RiskCategory
    confidence: ConfidenceLevel
    findings: CategorizedFindings
    risk_explanation: str
    evidence_and_sources: list[str] = Field(default_factory=list)
    missing_or_unavailable: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    scan_timestamp: datetime
    from_cache: dict[str, bool] = Field(default_factory=dict)
    limitations: str = (
        "Missing or unavailable intelligence is never treated as evidence of "
        "safety. Automated domain and IP intelligence is point-in-time."
    )

    @field_validator("scan_timestamp")
    @classmethod
    def _utc_scan_ts(cls, value: datetime) -> datetime:
        return (
            value.replace(tzinfo=UTC)
            if value.tzinfo is None
            else value.astimezone(UTC)
        )
