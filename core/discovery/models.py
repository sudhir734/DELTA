from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

DiscoveryAssetType = Literal[
    "subdomain",
    "public_url",
    "api_endpoint",
    "javascript_endpoint",
    "sitemap_entry",
    "interesting_path",
]
DiscoveryConfidence = Literal["HIGH", "MEDIUM", "LOW"]
DiscoveryStatus = Literal["completed", "partial", "failed"]


def _ensure_utc(value: datetime) -> datetime:
    return (
        value.replace(tzinfo=UTC)
        if value.tzinfo is None
        else value.astimezone(UTC)
    )


def _ensure_opt_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return _ensure_utc(value)


class DiscoverySubdomain(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(min_length=1, max_length=253)
    root_domain: str = Field(min_length=1, max_length=253)
    sources: list[str] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    confidence: DiscoveryConfidence = "MEDIUM"
    source_reliability: float = Field(default=0.7, ge=0.0, le=1.0)
    resolved_ipv4: list[str] = Field(default_factory=list)
    resolved_ipv6: list[str] = Field(default_factory=list)
    tls_correlated: bool | None = None
    evidence: str | None = None

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _utc_optional_dates(cls, value: datetime | None) -> datetime | None:
        return _ensure_opt_utc(value)


class DiscoveredAsset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_type: DiscoveryAssetType
    value: str = Field(min_length=1, max_length=2048)
    hostname: str | None = None
    related_ip: str | None = None
    discovery_source: str = Field(min_length=1)
    discovered_at: datetime
    confidence: DiscoveryConfidence = "MEDIUM"
    http_status: int | None = Field(default=None, ge=100, le=599)
    evidence: str | None = None
    query_params: list[str] = Field(default_factory=list)

    @field_validator("discovered_at")
    @classmethod
    def _utc_discovered(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class DiscoveryProviderStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider_name: str = Field(min_length=1)
    status: str = Field(min_length=1)
    item_count: int = Field(default=0, ge=0)
    cached: bool = False
    error_message: str | None = None


class DiscoveryCorrelation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    relation_type: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    sources: list[str] = Field(default_factory=list)


class DiscoveryReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discovery_id: str = Field(min_length=1)
    submitted_target: str = Field(min_length=1, max_length=2048)
    root_domain: str = Field(min_length=1, max_length=253)
    discovery_status: DiscoveryStatus
    authorized_subdomains: list[str] = Field(default_factory=list)
    subdomains: list[DiscoverySubdomain] = Field(default_factory=list)
    public_urls: list[DiscoveredAsset] = Field(default_factory=list)
    api_endpoints: list[DiscoveredAsset] = Field(default_factory=list)
    javascript_endpoints: list[DiscoveredAsset] = Field(default_factory=list)
    sitemap_entries: list[DiscoveredAsset] = Field(default_factory=list)
    interesting_paths: list[DiscoveredAsset] = Field(default_factory=list)
    correlations: list[DiscoveryCorrelation] = Field(default_factory=list)
    provider_statuses: list[DiscoveryProviderStatus] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)
    subdomain_count: int = Field(default=0, ge=0)
    url_count: int = Field(default=0, ge=0)
    endpoint_count: int = Field(default=0, ge=0)
    from_cache: dict[str, bool] = Field(default_factory=dict)
    started_at: datetime
    completed_at: datetime
    limitations: str = (
        "Discovery results reflect passively observed or bounded public assets only. "
        "Discovered paths and endpoints are unverified observations and do not prove vulnerabilities."
    )

    @field_validator("started_at", "completed_at")
    @classmethod
    def _utc_bounds(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
