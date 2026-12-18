from datetime import UTC

from core.models import (
    AnalysisResult,
    ProviderResult,
    ProviderStatus,
    RiskCategory,
)

_STATUS_MESSAGES = {
    ProviderStatus.NOT_FOUND: "No existing report was found.",
    ProviderStatus.RATE_LIMITED: "Provider quota exceeded; try again later.",
    ProviderStatus.UNAUTHORIZED: "Provider credentials were rejected.",
    ProviderStatus.FORBIDDEN: "Provider access was denied.",
    ProviderStatus.TIMEOUT: "Provider request timed out.",
    ProviderStatus.ERROR: "Provider request failed.",
    ProviderStatus.NOT_CONFIGURED: "Provider is not configured.",
}


def _value(value: int | None) -> str:
    return str(value) if value is not None else "Unavailable"


def _analysis_date(result: ProviderResult) -> str:
    if result.last_analysis_date is None:
        return "Unavailable"
    return result.last_analysis_date.astimezone(UTC).isoformat()


def _provider_section(result: ProviderResult) -> str:
    status_text = result.provider_status.value
    status_message = _STATUS_MESSAGES.get(result.provider_status)
    if status_message:
        status_text = f"{status_text} — {status_message}"

    return (
        f"Provider: {result.provider_name}\n"
        f"Status: {status_text}\n"
        f"Malicious: {_value(result.malicious)}\n"
        f"Suspicious: {_value(result.suspicious)}\n"
        f"Harmless: {_value(result.harmless)}\n"
        f"Undetected: {_value(result.undetected)}\n"
        f"Timeout: {_value(result.timeout)}\n"
        f"Reputation: {_value(result.reputation)}\n"
        f"Last Analysis: {_analysis_date(result)}"
    )


def generate_telegram_report(analysis: AnalysisResult) -> str:
    assessment = analysis.assessment
    score = (
        str(assessment.risk_score)
        if assessment.risk_score is not None
        else "Unavailable"
    )
    providers = "\n\n".join(
        _provider_section(result) for result in analysis.provider_results
    )
    reasons = (
        "\n".join(f"- {reason}" for reason in assessment.reasons)
        if assessment.reasons
        else "- No specific risk reason was established."
    )
    missing = (
        ", ".join(assessment.missing_sources)
        if assessment.missing_sources
        else "No providers unavailable"
    )

    if assessment.category in (RiskCategory.CRITICAL, RiskCategory.HIGH):
        recommendation = (
            "Avoid interacting with the target and investigate it further."
        )
    elif assessment.category == RiskCategory.MEDIUM:
        recommendation = (
            "Use caution and verify the target using additional trusted sources."
        )
    elif assessment.category == RiskCategory.LOW:
        recommendation = (
            "No strong risk signal was found; continue normal verification."
        )
    else:
        recommendation = (
            "Intelligence is insufficient; do not treat the target as safe."
        )

    limitations = (
        "Only configured provider evidence is assessed. Missing or unavailable "
        "data is not treated as clean."
    )
    return (
        "DELTA — CYBERSECURITY INTELLIGENCE REPORT\n\n"
        f"Target: {analysis.target}\n"
        f"Target Type: {analysis.target_type.upper()}\n"
        f"Scan ID: {analysis.scan_id}\n"
        f"Scan Time: {analysis.scan_time.astimezone(UTC).isoformat()}\n\n"
        f"Risk Category: {assessment.category.value}\n"
        f"Risk Score: {score}/100\n"
        f"Confidence: {assessment.confidence.value}\n\n"
        "VIRUSTOTAL RESULTS\n"
        + (
            providers
            if providers
            else "Provider: VirusTotal\nStatus: NOT_CONFIGURED"
        )
        + "\n\nASSESSMENT:\n"
        f"Evidence summary: {assessment.evidence_summary}\n"
        f"Risk reasons:\n{reasons}\n"
        f"Limitations: {limitations}\n"
        f"Recommendations: {recommendation}\n\n"
        f"Provider status: unavailable: {missing}\n\n"
        "Automated threat intelligence cannot guarantee that a target is safe."
    )


def split_telegram_message(
    text: str, max_chars: int = 3900
) -> list[str]:
    if max_chars < 1:
        raise ValueError("Telegram message limit must be positive.")
    if not text:
        return [""]

    chunks = []
    remaining = text
    while len(remaining) > max_chars:
        split_at = remaining.rfind("\n", 0, max_chars + 1)
        if split_at <= 0:
            split_at = max_chars
        chunks.append(remaining[:split_at].rstrip())
        remaining = remaining[split_at:].lstrip("\n")
    if remaining:
        chunks.append(remaining)
    return chunks
