from __future__ import annotations

from core.vulnerabilities.models import (
    AssetImportance,
    CveRecord,
    MatchConfidence,
    PriorityBreakdown,
    PriorityLevel,
    SoftwareObservation,
    VulnerabilityFinding,
)

_IMPORTANCE_WEIGHTS: dict[AssetImportance, float] = {
    "critical": 10.0,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.0,
}

_CONFIDENCE_MULTIPLIERS: dict[MatchConfidence, float] = {
    "confirmed_version_match": 1.0,
    "probable_product_match": 0.70,
    "possible_technology_match": 0.45,
    "insufficient_evidence": 0.20,
}


def priority_level_from_score(score: int) -> PriorityLevel:
    """Map numeric DELTA priority score (0-100) to priority band."""
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "INFO"


def compute_priority(
    cve: CveRecord,
    software: SoftwareObservation,
    match_confidence: MatchConfidence,
    *,
    has_m8_high_risk: bool = False,
    has_exposed_surface: bool = False,
) -> PriorityBreakdown:
    """Compute transparent DELTA priority without altering official CVSS/EPSS."""
    cvss_comp = (
        round((cve.cvss.score / 10.0) * 40.0, 2)
        if cve.cvss.score is not None
        else 0.0
    )
    epss_comp = (
        round(cve.epss.epss_score * 25.0, 2)
        if cve.epss.epss_score is not None
        else 0.0
    )
    kev_comp = 20.0 if cve.kev.listed else 0.0
    asset_comp = _IMPORTANCE_WEIGHTS.get(software.asset_importance, 5.0)
    context_comp = min(
        5.0,
        (3.0 if has_m8_high_risk else 0.0) + (2.0 if has_exposed_surface else 0.0),
    )

    raw_total = round(
        min(100.0, cvss_comp + epss_comp + kev_comp + asset_comp + context_comp), 2
    )
    multiplier = _CONFIDENCE_MULTIPLIERS.get(match_confidence, 0.20)
    final_score = max(0, min(100, round(raw_total * multiplier)))
    level = priority_level_from_score(final_score)

    parts = [
        f"CVSS={cvss_comp:.1f}/40"
        if cve.cvss.score is not None
        else "CVSS=0.0/40 (unknown)",
        f"EPSS={epss_comp:.1f}/25"
        if cve.epss.epss_score is not None
        else "EPSS=0.0/25 (unknown)",
        f"KEV={kev_comp:.1f}/20",
        f"AssetImportance({software.asset_importance})={asset_comp:.1f}/10",
        f"DeltaContext={context_comp:.1f}/5",
        f"Raw={raw_total:.1f}",
        f"ConfidenceMultiplier({match_confidence})={multiplier:.2f}",
        f"FinalPriority={final_score}/100 ({level})",
    ]
    return PriorityBreakdown(
        cvss_component=cvss_comp,
        epss_component=epss_comp,
        kev_component=kev_comp,
        asset_importance_component=asset_comp,
        delta_context_component=context_comp,
        confidence_multiplier=multiplier,
        raw_total=raw_total,
        delta_priority_score=final_score,
        delta_priority_level=level,
        explanation=" | ".join(parts),
    )


def prioritize_finding(
    cve: CveRecord,
    software: SoftwareObservation,
    match_confidence: MatchConfidence,
    match_reason: str,
    *,
    has_m8_high_risk: bool = False,
    has_exposed_surface: bool = False,
) -> VulnerabilityFinding:
    """Create a VulnerabilityFinding with transparent DELTA prioritization."""
    breakdown = compute_priority(
        cve,
        software,
        match_confidence,
        has_m8_high_risk=has_m8_high_risk,
        has_exposed_surface=has_exposed_surface,
    )
    return VulnerabilityFinding(
        cve=cve,
        asset_identifier=software.asset_identifier,
        software=software,
        match_confidence=match_confidence,
        match_reason=match_reason,
        priority=breakdown,
    )
