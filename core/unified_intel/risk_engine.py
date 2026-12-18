from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from core.dependency_intel.models import DependencyIntelReport
from core.domain_intel.models import DomainIntelReport
from core.models import RiskCategory
from core.repo_scanner.models import RepoScanReport
from core.unified_intel.models import (
    CorrelationConfidence,
    EvidenceRecord,
    UnifiedRiskAssessment,
    UnifiedRiskDimension,
)
from core.vulnerabilities.models import VulnerabilityAssessmentReport

_DEFAULT_WEIGHTS: dict[str, float] = {
    "infrastructure": 0.15,
    "vulnerabilities": 0.25,
    "repository": 0.15,
    "dependencies": 0.20,
    "secret_exposure": 0.15,
    "supply_chain": 0.10,
}


def _risk_category(score: int | None) -> RiskCategory:
    if score is None:
        return RiskCategory.UNKNOWN
    if score >= 80:
        return RiskCategory.CRITICAL
    if score >= 60:
        return RiskCategory.HIGH
    if score >= 30:
        return RiskCategory.MEDIUM
    return RiskCategory.LOW


def assess_unified_investigation_risk(
    *,
    investigation_id: str,
    assessment_id: str,
    m8_reports: Sequence[DomainIntelReport] = (),
    m10_reports: Sequence[VulnerabilityAssessmentReport] = (),
    m11_reports: Sequence[RepoScanReport] = (),
    m12_reports: Sequence[DependencyIntelReport] = (),
    extra_evidence: Sequence[EvidenceRecord] = (),
    weights: dict[str, float] | None = None,
    assessed_at: datetime | None = None,
) -> UnifiedRiskAssessment:
    """Compute explainable unified investigation risk across available M8-M12 intelligence."""
    now = assessed_at or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    else:
        now = now.astimezone(UTC)

    w = {**_DEFAULT_WEIGHTS, **(weights or {})}

    # 1. Infrastructure Dimension (M8)
    m8_scores = [r.risk_score for r in m8_reports if r.risk_score is not None]
    infra_avail = bool(m8_scores)
    infra_score = max(m8_scores) if m8_scores else None
    infra_ev = [
        f"M8 {r.normalized_target}: score={r.risk_score}/100 ({r.risk_category.value})"
        for r in m8_reports
        if r.risk_score is not None
    ][:5]

    # 2. Vulnerabilities Dimension (M10 + M12 deduplicated by CVE ID; keep CVSS/EPSS/KEV separate)
    best_cve_priority: dict[str, tuple[int, float | None, float | None, bool, str]] = {}
    for m10 in m10_reports:
        for vf in m10.findings:
            cid = vf.cve.cve_id
            sc = vf.priority.delta_priority_score
            prev = best_cve_priority.get(cid)
            if prev is None or sc > prev[0]:
                best_cve_priority[cid] = (
                    sc,
                    vf.cve.cvss.score,
                    vf.cve.epss.epss_score,
                    vf.cve.kev.listed,
                    f"M10 {cid} (DELTA={sc}, KEV={vf.cve.kev.listed})",
                )
    for m12 in m12_reports:
        for mv in m12.vulnerabilities:
            cid = mv.cve_id
            sc = mv.delta_priority_score
            prev = best_cve_priority.get(cid)
            if prev is None or sc > prev[0]:
                best_cve_priority[cid] = (
                    sc,
                    mv.cvss_score,
                    mv.epss_score,
                    mv.kev_listed,
                    f"M12 {cid} (DELTA={sc}, KEV={mv.kev_listed})",
                )

    vuln_avail = bool(m10_reports or any(m12.nodes for m12 in m12_reports))
    vuln_score: int | None = None
    if best_cve_priority:
        top_sc = max(v[0] for v in best_cve_priority.values())
        bonus = min(15, (len(best_cve_priority) - 1) * 4)
        vuln_score = min(100, top_sc + bonus)
    elif vuln_avail:
        vuln_score = 0

    official_cvss_max = max(
        (v[1] for v in best_cve_priority.values() if v[1] is not None), default=None
    )
    official_epss_max = max(
        (v[2] for v in best_cve_priority.values() if v[2] is not None), default=None
    )
    kev_match_count = sum(1 for v in best_cve_priority.values() if v[3])

    # 3. Repository Dimension (M11 — exclude secrets component if M12 handles secrets to avoid double count)
    m11_scores = [r.risk_summary.risk_score for r in m11_reports if r.risk_summary.risk_score is not None]
    repo_avail = bool(m11_scores)
    repo_score = max(m11_scores) if m11_scores else None
    repo_ev = [
        f"M11 {r.full_name}: score={r.risk_summary.risk_score}/100 ({r.risk_summary.risk_category.value})"
        for r in m11_reports
        if r.risk_summary.risk_score is not None
    ][:5]

    # 4. Dependencies Dimension (M12 dependency breakdown)
    dep_scores = [r.risk_summary.dependency_breakdown.score for r in m12_reports if r.nodes]
    dep_avail = bool(dep_scores)
    dep_score = max(dep_scores) if dep_scores else None
    dep_ev = [
        f"M12 {r.full_name}: dep={r.risk_summary.dependency_breakdown.score}/100 ({r.graph_stats.direct_count}D/{r.graph_stats.transitive_count}T)"
        for r in m12_reports
        if r.nodes
    ][:5]

    # 5. Secret Exposure Dimension (M12 or M11 fallback, deduplicated by masked fingerprint)
    sec_scores_m12 = [r.risk_summary.secret_breakdown.score for r in m12_reports]
    sec_avail = bool(m12_reports or m11_reports)
    sec_score: int | None = None
    sec_ev: list[str] = []
    if sec_scores_m12:
        sec_score = max(sec_scores_m12)
        for r in m12_reports:
            if r.secrets:
                sec_ev.append(f"M12 {r.full_name}: {len(r.secrets)} masked secret finding(s)")
    elif m11_reports:
        m11_sec_counts = sum(len(r.secret_summary) for r in m11_reports)
        sec_score = min(100, m11_sec_counts * 25) if m11_sec_counts else 0
        if m11_sec_counts:
            sec_ev.append(f"M11: {m11_sec_counts} masked secret finding(s)")

    # 6. Supply Chain Dimension (M12 supply-chain breakdown)
    sc_scores = [r.risk_summary.supply_chain_breakdown.score for r in m12_reports]
    sc_avail = bool(sc_scores)
    sc_score = max(sc_scores) if sc_scores else None
    sc_ev = [
        f"M12 {r.full_name}: supply_chain={r.risk_summary.supply_chain_breakdown.score}/100 ({len(r.supply_chain_findings)} indicators)"
        for r in m12_reports
        if r.supply_chain_findings
    ][:5]

    dimensions = [
        UnifiedRiskDimension(
            dimension="infrastructure",
            weight=w["infrastructure"],
            score=infra_score,
            available=infra_avail,
            source_subsystems=["M8"] if infra_avail else [],
            evidence=infra_ev,
            explanation=(
                f"Peak M8 infrastructure risk {infra_score}/100."
                if infra_avail
                else "No M8 Domain/IP intelligence attached to this investigation."
            ),
        ),
        UnifiedRiskDimension(
            dimension="vulnerabilities",
            weight=w["vulnerabilities"],
            score=vuln_score,
            available=vuln_avail,
            source_subsystems=["M10", "M12"] if vuln_avail else [],
            evidence=[v[4] for v in best_cve_priority.values()][:5],
            explanation=(
                f"{len(best_cve_priority)} unique CVE(s) correlated; KEV matches={kev_match_count}."
                if vuln_avail
                else "No M10 or M12 vulnerability observations attached."
            ),
        ),
        UnifiedRiskDimension(
            dimension="repository",
            weight=w["repository"],
            score=repo_score,
            available=repo_avail,
            source_subsystems=["M11"] if repo_avail else [],
            evidence=repo_ev,
            explanation=(
                f"Peak M11 static repository risk {repo_score}/100."
                if repo_avail
                else "No M11 GitHub repository static analysis attached."
            ),
        ),
        UnifiedRiskDimension(
            dimension="dependencies",
            weight=w["dependencies"],
            score=dep_score,
            available=dep_avail,
            source_subsystems=["M12"] if dep_avail else [],
            evidence=dep_ev,
            explanation=(
                f"Peak M12 dependency risk {dep_score}/100."
                if dep_avail
                else "No M12 dependency graph attached."
            ),
        ),
        UnifiedRiskDimension(
            dimension="secret_exposure",
            weight=w["secret_exposure"],
            score=sec_score,
            available=sec_avail,
            source_subsystems=["M12" if m12_reports else "M11"] if sec_avail else [],
            evidence=sec_ev,
            explanation=(
                f"Secret exposure score {sec_score}/100 (masked fingerprints only)."
                if sec_avail
                else "No repository secret inspection results attached."
            ),
        ),
        UnifiedRiskDimension(
            dimension="supply_chain",
            weight=w["supply_chain"],
            score=sc_score,
            available=sc_avail,
            source_subsystems=["M12"] if sc_avail else [],
            evidence=sc_ev,
            explanation=(
                f"Supply-chain indicator score {sc_score}/100."
                if sc_avail
                else "No M12 supply-chain analysis attached."
            ),
        ),
    ]

    missing_intel = [
        f"Missing {d.dimension} intelligence"
        for d in dimensions
        if not d.available
    ]

    available_dims = [d for d in dimensions if d.available and d.score is not None]
    if not available_dims and not extra_evidence:
        return UnifiedRiskAssessment(
            assessment_id=assessment_id,
            investigation_id=investigation_id,
            overall_risk_score=None,
            overall_risk_category=RiskCategory.UNKNOWN,
            confidence="INSUFFICIENT",
            dimensions=dimensions,
            official_cvss_max=None,
            official_epss_max=None,
            kev_match_count=0,
            missing_intelligence=missing_intel,
            recommended_actions=[
                "Attach or run M8 (Domain/IP), M9 (Discovery), M10 (CVEs), M11 (Repository), or M12 (Dependencies) scans on entities in this investigation."
            ],
            explanation="Insufficient evidence: zero subsystem risk results available, so unified risk remains UNKNOWN.",
            assessed_at=now,
        )

    avail_weight_sum = sum(d.weight for d in available_dims) or 1.0
    weighted_avg = (
        sum((d.score or 0) * d.weight for d in available_dims) / avail_weight_sum
    )
    peak_dim = max((d.score or 0) for d in available_dims) if available_dims else 0
    # Blend weighted contribution with highest critical severity so a single critical exposure (e.g. KEV or leaked root key) is never diluted away by clean dimensions
    blended = round(max(weighted_avg, peak_dim * 0.75))
    overall_score = max(0, min(100, blended))
    overall_cat = _risk_category(overall_score)

    avail_count = len(available_dims)
    confidence: CorrelationConfidence = (
        "HIGH"
        if avail_count >= 4
        else ("MEDIUM" if avail_count >= 2 else ("LOW" if avail_count == 1 else "INSUFFICIENT"))
    )

    recs: list[str] = []
    if kev_match_count > 0:
        recs.append(
            f"Immediate remediation advised: {kev_match_count} CISA KEV actively exploited CVE(s) correlated."
        )
    if sec_score and sec_score >= 40:
        recs.append(
            "Revoke and rotate masked secret exposures identified in repository/secret evidence."
        )
    if missing_intel:
        recs.append(
            f"Close {len(missing_intel)} intelligence gap(s) ({', '.join(d.dimension for d in dimensions if not d.available)}) for full confidence."
        )
    if not recs:
        recs.append("Maintain monitoring and verify analyst assertions on correlated entities.")

    dim_summary = ", ".join(
        f"{d.dimension}={d.score if d.score is not None else 'UNKNOWN'}"
        for d in dimensions
    )
    return UnifiedRiskAssessment(
        assessment_id=assessment_id,
        investigation_id=investigation_id,
        overall_risk_score=overall_score,
        overall_risk_category=overall_cat,
        confidence=confidence,
        dimensions=dimensions,
        official_cvss_max=official_cvss_max,
        official_epss_max=official_epss_max,
        kev_match_count=kev_match_count,
        missing_intelligence=missing_intel,
        recommended_actions=recs,
        explanation=(
            f"Unified Risk={overall_score}/100 ({overall_cat.value}, confidence={confidence}) "
            f"across {avail_count}/6 available dimensions: {dim_summary}."
        ),
        assessed_at=now,
    )
