from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from core.models import (
    ConfidenceLevel,
    ProviderResult,
    RiskCategory,
    TargetType,
)
from database.models import ScanStatus, ScanTargetType


class ErrorResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detail: str = Field(
        description="Sanitized human-readable error message.",
        examples=["Invalid or missing API key."],
    )


class HealthResponse(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "status": "ok",
                "app": "DELTA",
                "version": "0.5.0",
                "timestamp": "2026-12-17T09:30:00+00:00",
            }
        },
    )

    status: Literal["ok"]
    app: str
    version: str
    timestamp: datetime


class ProviderHealthSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider_name: str
    configured: bool
    available: bool
    operational_state: Literal[
        "verified_operational",
        "configured_unverified",
        "rate_limited",
        "unavailable",
        "not_configured",
    ] = "configured_unverified"
    used: int = Field(ge=0)
    limit: int | None = Field(default=None, ge=0)
    remaining: int | None = Field(default=None, ge=0)
    retry_after_seconds: float | None = Field(default=None, ge=0)
    last_success_at: datetime | None = None
    last_error_at: datetime | None = None
    last_error_status: str | None = None
    last_error_message: str | None = None
    error_count: int = Field(default=0, ge=0)
    rate_limit_count: int = Field(default=0, ge=0)


class CacheStatusSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    ttl_seconds: float = Field(ge=0)
    status: Literal["available", "disabled", "unavailable"]
    active_entries: int | None = Field(default=None, ge=0)
    hits: int = Field(default=0, ge=0)
    misses: int = Field(default=0, ge=0)


class StatusResponse(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "status": "ok",
                "database": "available",
                "cache": {
                    "enabled": True,
                    "ttl_seconds": 3600.0,
                    "status": "available",
                    "active_entries": 12,
                },
                "providers": [
                    {
                        "provider_name": "VirusTotal",
                        "configured": True,
                        "available": True,
                        "used": 2,
                        "limit": 4,
                        "remaining": 2,
                        "retry_after_seconds": None,
                    }
                ],
                "timestamp": "2026-12-17T09:30:00+00:00",
            }
        },
    )

    status: Literal["ok", "degraded"]
    database: Literal["available", "unavailable"]
    cache: CacheStatusSummary
    providers: list[ProviderHealthSummary]
    timestamp: datetime


class ScanRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"example": {"target": "example.com"}},
    )

    target: str = Field(
        min_length=1,
        max_length=2048,
        description="Public URL, domain, or IPv4/IPv6 address to inspect.",
    )


class ScanResponse(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "scan_id": "2c8d1f77-688b-4a7f-8339-f47f0eb3498c",
                "target": "example.com",
                "target_type": "domain",
                "scan_time": "2026-12-17T09:30:00+00:00",
                "scan_status": "completed",
                "risk_score": 10,
                "risk_category": "LOW",
                "confidence": "LOW",
                "reasons": [
                    "VirusTotal reported no malicious or suspicious detections; this is not proof of safety."
                ],
                "evidence_summary": "1 distinct provider(s) contributed evidence. Findings are retained per source and detection counts are not summed across providers.",
                "missing_sources": [],
                "provider_results": [],
                "persisted": True,
            }
        },
    )

    scan_id: str
    target: str
    target_type: TargetType
    scan_time: datetime
    scan_status: ScanStatus
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_category: RiskCategory
    confidence: ConfidenceLevel
    reasons: list[str]
    evidence_summary: str
    missing_sources: list[str]
    provider_results: list[ProviderResult]
    persisted: bool


class HistoryItemResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    target: str
    target_type: ScanTargetType
    scan_status: ScanStatus
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_category: RiskCategory
    confidence: ConfidenceLevel | None = None
    provider_results: list[ProviderResult]
    created_at: datetime


class HistoryResponse(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "example": {
                "items": [],
                "total": 0,
                "limit": 10,
                "offset": 0,
                "has_more": False,
            }
        },
    )

    items: list[HistoryItemResponse]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    has_more: bool


class DailyTrendPoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    date: str
    total: int = Field(ge=0)
    safe: int = Field(ge=0)
    suspicious: int = Field(ge=0)
    malicious: int = Field(ge=0)
    unknown: int = Field(ge=0)


class DashboardOverviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_scans: int = Field(ge=0)
    safe_count: int = Field(ge=0)
    suspicious_count: int = Field(ge=0)
    malicious_count: int = Field(ge=0)
    critical_and_high_count: int = Field(ge=0)
    unknown_count: int = Field(ge=0)
    risk_distribution: dict[str, int]
    daily_trends: list[DailyTrendPoint]
    recent_scans: list[HistoryItemResponse]
    service_status: StatusResponse
    timestamp: datetime
