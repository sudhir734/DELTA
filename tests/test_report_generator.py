from datetime import UTC, datetime

import pytest

from core.models import (
    AnalysisResult,
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskCategory,
)
from core.report_generator import (
    generate_telegram_report,
    split_telegram_message,
)


def _analysis(provider_result):
    return AnalysisResult(
        scan_id="test-scan-id",
        scan_time=datetime(2026, 12, 17, tzinfo=UTC),
        target="example.com",
        target_type="domain",
        provider_results=[provider_result],
        assessment=RiskAssessment(
            risk_score=None,
            category=RiskCategory.UNKNOWN,
            confidence=ConfidenceLevel.LOW,
            reasons=["No usable intelligence."],
            evidence_summary="No analysis data was returned.",
            missing_sources=["VirusTotal"],
        ),
    )


def test_report_keeps_missing_statistics_unavailable():
    result = ProviderResult(
        provider_name="VirusTotal",
        target="example.com",
        target_type="domain",
        provider_status=ProviderStatus.NOT_FOUND,
        error_message="A private API key must never be shown.",
    )

    report = generate_telegram_report(_analysis(result))

    assert "Risk Category: UNKNOWN" in report
    assert "Risk Score: Unavailable/100" in report
    assert "Status: NOT_FOUND — No existing report was found." in report
    assert "Malicious: Unavailable" in report
    assert "Suspicious: Unavailable" in report
    assert "Malicious: 0" not in report
    assert "private API key" not in report
    assert (
        "Automated threat intelligence cannot guarantee that a target is safe."
        in report
    )


def test_success_report_includes_real_findings_and_time():
    result = ProviderResult(
        provider_name="VirusTotal",
        target="example.com",
        target_type="domain",
        provider_status=ProviderStatus.SUCCESS,
        malicious=2,
        suspicious=1,
        harmless=10,
        undetected=4,
        timeout=0,
        reputation=-3,
        last_analysis_date=datetime(2026, 12, 1, tzinfo=UTC),
    )

    report = generate_telegram_report(_analysis(result))

    assert "Malicious: 2" in report
    assert "Suspicious: 1" in report
    assert "Reputation: -3" in report
    assert "Last Analysis: 2026-12-01T00:00:00+00:00" in report


def test_telegram_chunks_obey_limit_and_retain_long_content():
    text = "target=" + ("x" * 2500)

    chunks = split_telegram_message(text, max_chars=500)

    assert all(len(chunk) <= 500 for chunk in chunks)
    assert "".join(chunks) == text


def test_telegram_chunk_limit_must_be_positive():
    with pytest.raises(ValueError, match="positive"):
        split_telegram_message("text", max_chars=0)
