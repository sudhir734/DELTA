from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.models import ConfidenceLevel, ProviderResult, RiskCategory


class ScanStatus(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    PARTIAL = "partial"


ScanTargetType = Literal["URL", "DOMAIN", "IP"]


class ScanRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    telegram_user_id: int | None = Field(default=None, gt=0)
    api_identity: str | None = Field(default=None, min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=2048)
    target_type: ScanTargetType
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_category: RiskCategory
    confidence: ConfidenceLevel | None = None
    provider_results: list[ProviderResult]
    scan_status: ScanStatus
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def normalize_created_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def validate_exclusive_owner(self) -> "ScanRecord":
        has_tg = self.telegram_user_id is not None
        has_api = self.api_identity is not None
        if has_tg == has_api:
            raise ValueError(
                "ScanRecord must specify either telegram_user_id or api_identity."
            )
        return self
