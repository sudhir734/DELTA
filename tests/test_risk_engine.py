from datetime import UTC, datetime, timedelta

import pytest

from core.models import (
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskCategory,
)
from core.risk_engine import assess_risk

NOW = datetime(2026, 12, 17, tzinfo=UTC)


def _result(
    provider="VirusTotal",
    *,
    status=ProviderStatus.SUCCESS,
    malicious=None,
    suspicious=None,
    reputation=None,
    last_analysis_date=None,
):
    return ProviderResult(
        provider_name=provider,
        target="example.com",
        target_type="domain",
        provider_status=status,
        malicious=malicious,
        suspicious=suspicious,
        reputation=reputation,
        last_analysis_date=last_analysis_date,
    )


@pytest.mark.parametrize(
    ("malicious", "suspicious", "score", "category"),
    [
        (1, 0, 80, RiskCategory.HIGH),
        (3, 0, 90, RiskCategory.CRITICAL),
        (0, 1, 50, RiskCategory.MEDIUM),
        (0, 0, 10, RiskCategory.LOW),
    ],
)
def test_detection_findings_map_to_documented_score_bands(
    malicious, suspicious, score, category
):
    result = _result(malicious=malicious, suspicious=suspicious)

    assessment = assess_risk([result], now=NOW)

    assert assessment.risk_score == score
    assert assessment.category == category


def test_unavailable_or_missing_evidence_is_unknown_not_low():
    result = _result(status=ProviderStatus.NOT_FOUND)

    assessment = assess_risk(
        [result], expected_sources=["VirusTotal"], now=NOW
    )

    assert assessment.category == RiskCategory.UNKNOWN
    assert assessment.risk_score is None
    assert assessment.confidence == ConfidenceLevel.LOW
    assert assessment.missing_sources == ["VirusTotal"]


def test_success_without_analysis_statistics_is_unknown():
    assessment = assess_risk(
        [_result()], expected_sources=["VirusTotal"], now=NOW
    )

    assert assessment.category == RiskCategory.UNKNOWN
    assert assessment.risk_score is None


def test_zero_detections_are_not_described_as_proof_of_safety():
    assessment = assess_risk(
        [_result(malicious=0, suspicious=0)], now=NOW
    )

    assert assessment.category == RiskCategory.LOW
    assert any("not proof of safety" in reason for reason in assessment.reasons)


def test_duplicate_provider_results_only_contribute_one_vote():
    malicious = _result(malicious=1)
    other = _result("Other", malicious=0, suspicious=0)

    assessment = assess_risk(
        [malicious, malicious, other],
        expected_sources=["VirusTotal", "Other"],
        now=NOW,
    )

    assert assessment.risk_score == 52
    assert "2 distinct provider(s)" in assessment.evidence_summary
    assert any("counted once" in reason for reason in assessment.reasons)


def test_old_evidence_has_less_weight_and_is_disclosed():
    recent = datetime(2026, 12, 1, tzinfo=UTC)
    fresh_results = [
        _result(malicious=1, last_analysis_date=recent),
        _result("Other", malicious=0, suspicious=0, last_analysis_date=recent),
    ]
    stale_results = [
        _result(
            malicious=1,
            last_analysis_date=NOW - timedelta(days=500),
        ),
        fresh_results[1],
    ]

    fresh = assess_risk(
        fresh_results,
        expected_sources=["VirusTotal", "Other"],
        now=NOW,
    )
    stale = assess_risk(
        stale_results,
        expected_sources=["VirusTotal", "Other"],
        now=NOW,
    )

    assert stale.risk_score < fresh.risk_score
    assert any("older than 180 days" in reason for reason in stale.reasons)


def test_conflicting_sources_lower_confidence():
    assessment = assess_risk(
        [
            _result(malicious=1),
            _result("Other", malicious=0, suspicious=0),
        ],
        expected_sources=["VirusTotal", "Other"],
        now=NOW,
    )

    assert assessment.confidence == ConfidenceLevel.LOW
    assert any("disagree substantially" in reason for reason in assessment.reasons)
