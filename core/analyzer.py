import asyncio
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from bot.detector import TargetResult
from core.models import (
    AnalysisResponse,
    AnalysisResult,
    ProviderResult,
    ProviderStatus,
    TargetType,
)
from core.report_generator import generate_telegram_report
from core.risk_engine import assess_risk

logger = logging.getLogger(__name__)


class AnalysisProvider(Protocol):
    provider_name: str

    async def get_report(
        self, target_type: TargetType, target: str
    ) -> ProviderResult: ...


class AnalysisService:
    def __init__(self, providers: Sequence[AnalysisProvider]) -> None:
        self._providers = tuple(providers)
        provider_names = [provider.provider_name.casefold() for provider in providers]
        if len(provider_names) != len(set(provider_names)):
            raise ValueError("Provider names must be unique.")

    async def _query_provider(
        self,
        provider: AnalysisProvider,
        target_type: TargetType,
        target: str,
    ) -> ProviderResult:
        try:
            result = await provider.get_report(target_type, target)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate provider failures
            logger.error(
                "Provider %s failed with %s.",
                provider.provider_name,
                type(exc).__name__,
            )
            return ProviderResult(
                provider_name=provider.provider_name,
                target=target,
                target_type=target_type,
                provider_status=ProviderStatus.ERROR,
                error_message="Provider request failed unexpectedly.",
            )

        if (
            not isinstance(result, ProviderResult)
            or result.provider_name.casefold() != provider.provider_name.casefold()
            or result.target != target
            or result.target_type != target_type
        ):
            logger.error(
                "Provider %s returned an invalid result.",
                provider.provider_name,
            )
            return ProviderResult(
                provider_name=provider.provider_name,
                target=target,
                target_type=target_type,
                provider_status=ProviderStatus.ERROR,
                error_message="Provider returned an invalid result.",
            )
        return result

    async def analyze(self, target: TargetResult) -> AnalysisResponse:
        if (
            not target.get("valid")
            or target.get("type") not in {"url", "domain", "ip"}
            or not isinstance(target.get("value"), str)
        ):
            raise ValueError("Analysis requires a validated target.")

        target_type: TargetType = target["type"]
        original_target = target["value"]
        provider_target = (
            target.get("domain", original_target)
            if target_type == "domain"
            else original_target
        )
        scan_time = datetime.now(UTC)

        provider_results = await asyncio.gather(
            *(
                self._query_provider(provider, target_type, provider_target)
                for provider in self._providers
            )
        )
        assessment = assess_risk(
            provider_results,
            expected_sources=[
                provider.provider_name for provider in self._providers
            ],
            now=scan_time,
        )
        analysis = AnalysisResult(
            scan_id=str(uuid4()),
            scan_time=scan_time,
            target=original_target,
            target_type=target_type,
            provider_results=provider_results,
            assessment=assessment,
        )
        return AnalysisResponse(
            analysis=analysis,
            telegram_report=generate_telegram_report(analysis),
        )
