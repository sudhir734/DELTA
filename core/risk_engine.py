from datetime import UTC, datetime

from core.models import (
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskCategory,
)

_SOURCE_RELIABILITY = {
    "virustotal": 0.9,
}
_SECONDS_PER_DAY = 24 * 60 * 60


def _source_score(result: ProviderResult) -> tuple[int | None, list[str]]:
    if result.provider_status != ProviderStatus.SUCCESS:
        return None, []

    scores = []
    reasons = []
    if result.malicious is not None and result.malicious > 0:
        scores.append(min(100, 80 + (result.malicious - 1) * 5))
        reasons.append(
            f"{result.provider_name} reported {result.malicious} malicious detections."
        )
    if result.suspicious is not None and result.suspicious > 0:
        scores.append(min(70, 50 + (result.suspicious - 1) * 5))
        reasons.append(
            f"{result.provider_name} reported {result.suspicious} suspicious detections."
        )

    counts_are_clear = result.malicious == 0 and result.suspicious == 0
    if counts_are_clear:
        scores.append(10)
        reasons.append(
            f"{result.provider_name} reported no malicious or suspicious detections; "
            "this is not proof of safety."
        )

    if result.reputation is not None and result.reputation < 0:
        scores.append(45)
        reasons.append(
            f"{result.provider_name} reported negative reputation "
            f"({result.reputation})."
        )

    if result.reputation is not None and result.reputation > 0 and not scores:
        scores.append(10)
        reasons.append(
            f"{result.provider_name} reported positive reputation; this is not "
            "proof of safety."
        )

    return (max(scores), reasons) if scores else (None, [])


def _freshness_weight(
    timestamp: datetime | None, now: datetime
) -> tuple[float, bool]:
    if timestamp is None:
        return 0.6, False
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)

    age_days = max(0, (now - timestamp).total_seconds()) / _SECONDS_PER_DAY
    return max(0.25, 1.0 - 0.75 * age_days / 365), age_days > 180


def _deduplicate_sources(
    results: list[ProviderResult],
) -> tuple[list[ProviderResult], list[str]]:
    grouped: dict[str, list[ProviderResult]] = {}
    for result in results:
        grouped.setdefault(result.provider_name.casefold(), []).append(result)

    unique = []
    reasons = []
    for duplicate_results in grouped.values():
        if len(duplicate_results) > 1:
            reasons.append(
                f"Duplicate {duplicate_results[0].provider_name} results were "
                "counted once."
            )

        def rank(result: ProviderResult) -> tuple[int, int]:
            score, _ = _source_score(result)
            return (
                int(result.provider_status == ProviderStatus.SUCCESS),
                score if score is not None else -1,
            )

        unique.append(max(duplicate_results, key=rank))
    return unique, reasons


def assess_risk(
    results: list[ProviderResult],
    expected_sources: list[str] | None = None,
    *,
    now: datetime | None = None,
) -> RiskAssessment:
    """Score findings, not probability.

    A source score is 80 + 5 per additional malicious detection (capped at
    100), 50 + 5 per additional suspicious detection (capped at 70), 10 when
    both counts are explicitly zero, 45 for negative reputation, or 10 for
    positive reputation without detection counts. When more than one signal
    exists, the strongest source score is used. Each provider contributes one
    weighted vote: reliability (VirusTotal 0.9; other sources 0.6) multiplied
    by provider confidence (0.75 when unspecified) and freshness. Freshness
    declines linearly from 1.0 to a 0.25 floor over 365 days; missing dates
    receive 0.6. Weighted scores map to CRITICAL (90+), HIGH (70-89),
    MEDIUM (40-69), or LOW (0-39). No usable evidence yields UNKNOWN.
    """
    current_time = now or datetime.now(UTC)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)

    unique_results, reasons = _deduplicate_sources(results)
    expected = (
        list(dict.fromkeys(expected_sources))
        if expected_sources is not None
        else list(dict.fromkeys(result.provider_name for result in unique_results))
    )
    expected_keys = {source.casefold() for source in expected}
    successful = [
        result
        for result in unique_results
        if result.provider_status == ProviderStatus.SUCCESS
    ]
    successful_keys = {result.provider_name.casefold() for result in successful}
    missing = [
        source for source in expected if source.casefold() not in successful_keys
    ]

    scored: list[tuple[ProviderResult, int, float]] = []
    for result in successful:
        source_score, source_reasons = _source_score(result)
        if source_score is None:
            continue

        freshness, is_stale = _freshness_weight(
            result.last_analysis_date, current_time
        )
        confidence = result.confidence if result.confidence is not None else 0.75
        reliability = _SOURCE_RELIABILITY.get(
            result.provider_name.casefold(), 0.6
        )
        scored.append(
            (result, source_score, reliability * confidence * freshness)
        )
        reasons.extend(source_reasons)
        if is_stale:
            reasons.append(
                f"{result.provider_name} evidence is older than 180 days and "
                "has reduced influence."
            )

    if not scored:
        reasons.append("No available provider returned usable risk evidence.")
        return RiskAssessment(
            risk_score=None,
            category=RiskCategory.UNKNOWN,
            confidence=ConfidenceLevel.LOW,
            reasons=reasons,
            evidence_summary=(
                "No usable intelligence is available. UNKNOWN does not mean safe."
            ),
            missing_sources=missing,
        )

    total_weight = sum(weight for _, _, weight in scored)
    risk_score = round(
        sum(source_score * weight for _, source_score, weight in scored)
        / total_weight
    )
    category = (
        RiskCategory.CRITICAL
        if risk_score >= 90
        else RiskCategory.HIGH
        if risk_score >= 70
        else RiskCategory.MEDIUM
        if risk_score >= 40
        else RiskCategory.LOW
    )

    score_values = [source_score for _, source_score, _ in scored]
    spread = max(score_values) - min(score_values)
    if spread >= 40:
        reasons.append(
            "Providers disagree substantially; review each finding separately."
        )

    coverage = (
        len(successful_keys & expected_keys) / len(expected_keys)
        if expected_keys
        else 1.0
    )
    if len(scored) >= 3 and coverage >= 0.75 and spread < 40:
        confidence_level = ConfidenceLevel.HIGH
    elif len(scored) >= 2 and coverage >= 0.4 and spread < 40:
        confidence_level = ConfidenceLevel.MEDIUM
    else:
        confidence_level = ConfidenceLevel.LOW

    if category == RiskCategory.LOW:
        reasons.append(
            "Available evidence indicates a low score; it cannot establish "
            "that the target is safe."
        )

    return RiskAssessment(
        risk_score=risk_score,
        category=category,
        confidence=confidence_level,
        reasons=reasons,
        evidence_summary=(
            f"{len(scored)} distinct provider(s) contributed evidence. "
            "Findings are retained per source and detection counts are not "
            "summed across providers."
        ),
        missing_sources=missing,
    )
