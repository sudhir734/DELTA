from __future__ import annotations

from collections.abc import Sequence

from core.dependency_intel.models import (
    DependencyGraphStats,
    DependencyNode,
    DependencyRiskSummary,
    DependencyScoreBreakdown,
    DependencyVulnerabilityMatch,
    SecretIntelFinding,
    SecretScoreBreakdown,
    SupplyChainFinding,
    SupplyChainScoreBreakdown,
)
from core.models import ConfidenceLevel, RiskCategory

_CONF_WEIGHT = {
    ConfidenceLevel.HIGH: 1.0,
    ConfidenceLevel.MEDIUM: 0.70,
    ConfidenceLevel.LOW: 0.40,
}

_SECRET_IMPACT = {
    "private_key": 32.0,
    "aws_credential": 26.0,
    "github_token": 28.0,
    "gitlab_token": 28.0,
    "azure_credential": 26.0,
    "database_uri_password": 25.0,
    "google_api_key": 20.0,
    "oauth_or_api_token": 22.0,
    "webhook_secret": 18.0,
    "jwt_token": 16.0,
    "config_password": 14.0,
}


def risk_category_from_score(score: int | None) -> RiskCategory:
    if score is None:
        return RiskCategory.UNKNOWN
    if score >= 80:
        return RiskCategory.CRITICAL
    if score >= 60:
        return RiskCategory.HIGH
    if score >= 30:
        return RiskCategory.MEDIUM
    return RiskCategory.LOW


def score_dependencies(
    *,
    nodes: Sequence[DependencyNode],
    graph_stats: DependencyGraphStats,
    vulnerabilities: Sequence[DependencyVulnerabilityMatch],
) -> DependencyScoreBreakdown:
    """Compute transparent 0-100 DELTA dependency risk without altering CVSS/EPSS/KEV."""
    affected = [v for v in vulnerabilities if v.verdict != "not_affected"]
    if not nodes:
        return DependencyScoreBreakdown(
            score=0,
            category=RiskCategory.UNKNOWN,
            explanation="No dependency nodes inspected; dependency risk remains UNKNOWN until manifests are analyzed.",
        )
    if not affected:
        base_score = 10 if graph_stats.incomplete_coverage else 0
        cat = RiskCategory.LOW if not graph_stats.incomplete_coverage else RiskCategory.UNKNOWN
        return DependencyScoreBreakdown(
            evidence_confidence=10.0 if not graph_stats.incomplete_coverage else 4.0,
            score=base_score,
            category=cat,
            explanation=(
                "No CVE matches confirmed from available observations; "
                + (
                    "coverage is incomplete (missing lockfile or unresolved versions), so unknown risk cannot be ruled out."
                    if graph_stats.incomplete_coverage
                    else "all resolved dependencies checked cleanly against retrieved M10 CVE data."
                )
            ),
        )

    # Deduplicate by CVE so duplicate dependency paths do not double-count the same CVE
    best_by_cve: dict[str, DependencyVulnerabilityMatch] = {}
    for v in affected:
        prev = best_by_cve.get(v.cve_id)
        if prev is None or v.delta_priority_score > prev.delta_priority_score:
            best_by_cve[v.cve_id] = v

    unique_matches = list(best_by_cve.values())
    max_cvss = max((v.cvss_score or 0.0) for v in unique_matches)
    vuln_comp = min(
        40.0,
        round((max_cvss / 10.0) * 28.0 + min(12.0, (len(unique_matches) - 1) * 4.0), 2),
    )

    max_epss = max((v.epss_score or 0.0) for v in unique_matches)
    epss_comp = min(20.0, round(max_epss * 20.0, 2))

    has_kev = any(v.kev_listed for v in unique_matches)
    kev_comp = 15.0 if has_kev else 0.0

    # Reachability / direct production exposure component (up to 15)
    has_direct = any(v.classification == "direct" for v in affected)
    reach_comp = 15.0 if has_direct else 9.0

    conf_weight = 1.0
    if any(v.verdict == "confirmed_version_match" for v in unique_matches):
        conf_weight = 1.0
    elif any(v.verdict == "probable_product_match" for v in unique_matches):
        conf_weight = 0.70
    else:
        conf_weight = 0.45
    conf_comp = round(conf_weight * 10.0, 2)

    raw_total = min(
        100.0,
        (vuln_comp + epss_comp + kev_comp + reach_comp + conf_comp)
        if conf_weight == 1.0
        else (vuln_comp + epss_comp + kev_comp + reach_comp) * conf_weight + conf_comp,
    )
    score = max(0, min(100, round(raw_total)))
    cat = risk_category_from_score(score)
    return DependencyScoreBreakdown(
        vulnerability_exposure=vuln_comp,
        exploit_probability=epss_comp,
        kev_status=kev_comp,
        reachability_importance=reach_comp,
        evidence_confidence=conf_comp,
        score=score,
        category=cat,
        explanation=(
            f"Vuln={vuln_comp:.1f}/40 (unique_cves={len(unique_matches)}, max_cvss={max_cvss:.1f}) | "
            f"EPSS={epss_comp:.1f}/20 | KEV={kev_comp:.1f}/15 | "
            f"Reachability={reach_comp:.1f}/15 | Confidence={conf_comp:.1f}/10 -> {score}/100 ({cat.value})"
        ),
    )


def score_secrets(secrets: Sequence[SecretIntelFinding]) -> SecretScoreBreakdown:
    """Compute transparent 0-100 DELTA secret exposure risk."""
    if not secrets:
        return SecretScoreBreakdown(
            score=0,
            category=RiskCategory.LOW,
            explanation="No unmasked credential patterns detected across inspected text files.",
        )

    # Deduplicate by hmac_fingerprint so repeated copies add only the bounded duplication score
    by_fp: dict[str, SecretIntelFinding] = {}
    for s in secrets:
        prev = by_fp.get(s.hmac_fingerprint)
        if prev is None or _SECRET_IMPACT.get(s.secret_type, 14.0) > _SECRET_IMPACT.get(prev.secret_type, 14.0):
            by_fp[s.hmac_fingerprint] = s

    unique = list(by_fp.values())
    top_impact = max(_SECRET_IMPACT.get(s.secret_type, 14.0) for s in unique)
    impact_comp = min(45.0, round(top_impact + min(13.0, (len(unique) - 1) * 5.0), 2))

    # Location & context component (0..25)
    loc_scores = []
    for s in unique:
        if s.exposure_context in {"source_code", "env_or_config_file", "ci_or_config_yaml"}:
            loc_scores.append(25.0)
        elif s.exposure_context == "lockfile_or_manifest":
            loc_scores.append(18.0)
        else:
            loc_scores.append(10.0)
    loc_comp = min(25.0, max(loc_scores))

    conf_comp = round(
        max(_CONF_WEIGHT.get(s.confidence, 0.4) for s in unique) * 15.0, 2
    )
    has_dup = any(s.duplicate_count > 1 for s in secrets)
    dup_comp = 15.0 if any(s.duplicate_status == "duplicate_across_scans" for s in secrets) else (9.0 if has_dup else 3.0)

    score = max(0, min(100, round(impact_comp + loc_comp + conf_comp + dup_comp)))
    cat = risk_category_from_score(score)
    return SecretScoreBreakdown(
        impact_component=impact_comp,
        location_context_component=loc_comp,
        confidence_component=conf_comp,
        duplication_component=dup_comp,
        score=score,
        category=cat,
        explanation=(
            f"Impact={impact_comp:.1f}/45 (unique_secrets={len(unique)}) | "
            f"Context={loc_comp:.1f}/25 | Confidence={conf_comp:.1f}/15 | "
            f"Duplication={dup_comp:.1f}/15 -> {score}/100 ({cat.value})"
        ),
    )


def score_supply_chain(
    findings: Sequence[SupplyChainFinding],
) -> SupplyChainScoreBreakdown:
    """Compute transparent 0-100 supply-chain risk breakdown."""
    if not findings:
        return SupplyChainScoreBreakdown(
            score=0,
            category=RiskCategory.LOW,
            explanation="No supply-chain anomaly indicators triggered across analyzed manifests and registry metadata.",
        )

    sev_pts = {"CRITICAL": 28.0, "HIGH": 20.0, "MEDIUM": 11.0, "LOW": 4.0, "INFO": 1.0}
    id_anom = 0.0
    reg_anom = 0.0
    script_anom = 0.0
    meta_anom = 0.0

    for f in findings:
        pts = sev_pts.get(f.severity, 4.0) * _CONF_WEIGHT.get(f.confidence, 0.7)
        if f.indicator_type in {"typosquatting_indicator", "dependency_confusion_indicator"}:
            id_anom += pts
        elif f.indicator_type in {"untrusted_registry_reference", "insecure_registry_url", "source_repository_mismatch"}:
            reg_anom += pts
        elif f.indicator_type in {"risky_install_script", "lifecycle_hook_present"}:
            script_anom += pts
        else:
            meta_anom += pts

    id_comp = min(30.0, round(id_anom, 2))
    reg_comp = min(25.0, round(reg_anom, 2))
    script_comp = min(25.0, round(script_anom, 2))
    meta_comp = min(10.0, round(meta_anom, 2))
    conf_comp = round(max(_CONF_WEIGHT.get(f.confidence, 0.4) for f in findings) * 10.0, 2)

    score = max(0, min(100, round(id_comp + reg_comp + script_comp + meta_comp + conf_comp)))
    cat = risk_category_from_score(score)
    return SupplyChainScoreBreakdown(
        identity_anomalies=id_comp,
        registry_source_inconsistency=reg_comp,
        install_script_behavior=script_comp,
        metadata_integrity_anomalies=meta_comp,
        evidence_confidence=conf_comp,
        score=score,
        category=cat,
        explanation=(
            f"Identity={id_comp:.1f}/30 | Registry/Source={reg_comp:.1f}/25 | "
            f"Scripts={script_comp:.1f}/25 | Integrity/Meta={meta_comp:.1f}/10 | "
            f"Confidence={conf_comp:.1f}/10 -> {score}/100 ({cat.value})"
        ),
    )


def compute_unified_risk_summary(
    *,
    nodes: Sequence[DependencyNode],
    graph_stats: DependencyGraphStats,
    vulnerabilities: Sequence[DependencyVulnerabilityMatch],
    secrets: Sequence[SecretIntelFinding],
    supply_chain_findings: Sequence[SupplyChainFinding],
    files_analyzed: int,
) -> DependencyRiskSummary:
    """Combine M12 sub-scores without masking unknowns or double-counting evidence."""
    dep_bd = score_dependencies(
        nodes=nodes, graph_stats=graph_stats, vulnerabilities=vulnerabilities
    )
    sec_bd = score_secrets(secrets)
    sc_bd = score_supply_chain(supply_chain_findings)

    coverage_notes = list(graph_stats.coverage_notes)
    if files_analyzed == 0 and not nodes and not secrets:
        return DependencyRiskSummary(
            overall_risk_score=None,
            overall_risk_category=RiskCategory.UNKNOWN,
            confidence=ConfidenceLevel.LOW,
            dependency_breakdown=dep_bd,
            secret_breakdown=sec_bd,
            supply_chain_breakdown=sc_bd,
            coverage_notes=coverage_notes or ["Zero repository files were inspected."],
            explanation="Zero repository files could be analyzed; overall risk remains UNKNOWN.",
        )

    sub_scores = [dep_bd.score, sec_bd.score, sc_bd.score]
    peak = max(sub_scores)
    # Multi-vector compound risk bonus capped carefully so a single vector retains clear attribution
    elevated_vectors = sum(1 for s in sub_scores if s >= 35)
    overall = min(100, peak + (5 * max(0, elevated_vectors - 1)))
    if graph_stats.incomplete_coverage and overall == 0 and not secrets:
        overall_cat = RiskCategory.UNKNOWN
    else:
        overall_cat = risk_category_from_score(overall)

    conf = (
        ConfidenceLevel.HIGH
        if (files_analyzed >= 1 and not graph_stats.incomplete_coverage)
        else (ConfidenceLevel.MEDIUM if files_analyzed >= 1 else ConfidenceLevel.LOW)
    )
    return DependencyRiskSummary(
        overall_risk_score=overall,
        overall_risk_category=overall_cat,
        confidence=conf,
        dependency_breakdown=dep_bd,
        secret_breakdown=sec_bd,
        supply_chain_breakdown=sc_bd,
        coverage_notes=coverage_notes,
        explanation=(
            f"Overall={overall}/100 ({overall_cat.value}) from Dependency={dep_bd.score}, "
            f"SecretExposure={sec_bd.score}, SupplyChain={sc_bd.score}."
        ),
    )
