import asyncio

from bot.detector import detect_target
from core.analyzer import AnalysisService
from core.models import ProviderResult, ProviderStatus, RiskCategory


class FakeProvider:
    provider_name = "VirusTotal"

    def __init__(self, result=None, failure=None):
        self.result = result
        self.failure = failure
        self.calls = []

    async def get_report(self, target_type, target):
        self.calls.append((target_type, target))
        if self.failure:
            raise self.failure
        return self.result


def test_analyzer_calls_provider_and_returns_report_and_risk():
    provider = FakeProvider(
        ProviderResult(
            provider_name="VirusTotal",
            target="example.com",
            target_type="domain",
            provider_status=ProviderStatus.SUCCESS,
            malicious=2,
            suspicious=0,
            harmless=4,
            undetected=1,
        )
    )
    service = AnalysisService([provider])
    target = detect_target("Example.com")

    response = asyncio.run(service.analyze(target))

    assert provider.calls == [("domain", "example.com")]
    assert response.analysis.target == "Example.com"
    assert response.analysis.provider_results[0].malicious == 2
    assert response.analysis.assessment.category == RiskCategory.HIGH
    assert "Risk Category: HIGH" in response.telegram_report


def test_analyzer_preserves_not_found_as_unknown():
    provider = FakeProvider(
        ProviderResult(
            provider_name="VirusTotal",
            target="example.com",
            target_type="domain",
            provider_status=ProviderStatus.NOT_FOUND,
            error_message="No report.",
        )
    )

    response = asyncio.run(
        AnalysisService([provider]).analyze(detect_target("example.com"))
    )

    assert response.analysis.assessment.category == RiskCategory.UNKNOWN
    assert response.analysis.assessment.risk_score is None
    assert response.analysis.provider_results[0].malicious is None
    assert "Status: NOT_FOUND" in response.telegram_report


def test_unexpected_provider_exception_is_sanitized_and_does_not_crash():
    provider = FakeProvider(failure=RuntimeError("private implementation detail"))

    response = asyncio.run(
        AnalysisService([provider]).analyze(detect_target("example.com"))
    )

    normalized = response.analysis.provider_results[0]
    assert normalized.provider_status == ProviderStatus.ERROR
    assert normalized.error_message == "Provider request failed unexpectedly."
    assert response.analysis.assessment.category == RiskCategory.UNKNOWN
    assert "private implementation detail" not in response.telegram_report


def test_analyzer_rejects_invalid_detector_result():
    invalid_target = detect_target("not a domain")

    try:
        asyncio.run(AnalysisService([]).analyze(invalid_target))
    except ValueError as exc:
        assert "validated target" in str(exc)
    else:
        raise AssertionError("Invalid target should not be analyzed.")
