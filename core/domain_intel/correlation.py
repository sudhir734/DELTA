from datetime import UTC, datetime, timedelta

from core.domain_intel.models import (
    CategorizedFindings,
    CorrelationFinding,
    DnsIntelligence,
    IntelLookupStatus,
    IpIntelligence,
    RdapIntelligence,
    TlsIntelligence,
)
from core.domain_intel.network import is_restricted_ip
from core.models import (
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskCategory,
    TargetType,
)
from core.risk_engine import assess_risk


def correlate_and_assess(
    *,
    target_type: TargetType,
    normalized_target: str,
    dns: DnsIntelligence,
    ip_intel: list[IpIntelligence],
    rdap: RdapIntelligence,
    tls: TlsIntelligence,
    threat_results: list[ProviderResult],
    expected_threat_sources: list[str],
    now: datetime | None = None,
) -> tuple[
    list[CorrelationFinding],
    CategorizedFindings,
    RiskAssessment,
    list[str],
    list[str],
    list[str],
]:
    """Correlate M8 domain/IP intelligence with existing risk assessment."""
    current_time = now or datetime.now(UTC)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)

    correlations: list[CorrelationFinding] = []
    findings = CategorizedFindings()
    evidence_sources: list[str] = []
    missing_unavailable: list[str] = []
    recommended: list[str] = []

    resolved_ips = list(dict.fromkeys(dns.resolved_ipv4 + dns.resolved_ipv6))
    if resolved_ips:
        correlations.append(
            CorrelationFinding(
                relation_type="domain_to_ip" if target_type != "ip" else "target_ip",
                summary=f"{normalized_target} resolves to {', '.join(resolved_ips)}.",
                sources=[dns.source],
            )
        )
        findings.informational.append(
            f"Resolved IP address(es): {', '.join(resolved_ips)}."
        )
        evidence_sources.append(f"DNS ({dns.source})")

    restricted_dns_ips = [ip for ip in resolved_ips if is_restricted_ip(ip)]
    if restricted_dns_ips:
        findings.suspicious.append(
            "DNS returned non-public/restricted IP address(es): "
            + ", ".join(restricted_dns_ips)
            + "."
        )

    ns_dns = sorted({r.value.lower() for r in dns.records if r.record_type == "NS"})
    mx_dns = sorted({r.value.lower() for r in dns.records if r.record_type == "MX"})
    if ns_dns:
        findings.informational.append(
            f"DNS nameservers: {', '.join(ns_dns)}."
        )
    if mx_dns:
        correlations.append(
            CorrelationFinding(
                relation_type="domain_to_mx",
                summary=f"{normalized_target} routes mail through {', '.join(mx_dns)}.",
                sources=[dns.source],
            )
        )
        findings.informational.append(f"Mail servers (MX): {', '.join(mx_dns)}.")

    # Correlate IP -> ASN / ISP / Geo
    for ip_item in ip_intel:
        if ip_item.status == IntelLookupStatus.SUCCESS:
            evidence_sources.append(f"IP-Intel ({ip_item.ip_address}: {ip_item.source})")
            asn_label = " ".join(
                part for part in (ip_item.asn, ip_item.as_org or ip_item.isp_org) if part
            ) or "Unknown ASN"
            loc = ", ".join(
                part for part in (ip_item.region, ip_item.country) if part
            )
            summary = f"{ip_item.ip_address} belongs to {asn_label}"
            if ip_item.network_prefix:
                summary += f" ({ip_item.network_prefix})"
            if loc:
                summary += f" [{loc}]"
            correlations.append(
                CorrelationFinding(
                    relation_type="ip_to_asn",
                    summary=summary + ".",
                    sources=[ip_item.source],
                )
            )
            findings.informational.append(summary + ".")
        else:
            missing_unavailable.append(
                f"IP enrichment for {ip_item.ip_address}: {ip_item.status.value}"
            )
            findings.unavailable.append(
                f"IP intelligence for {ip_item.ip_address} is {ip_item.status.value}."
            )

    # Correlate RDAP
    if target_type != "ip":
        if rdap.status == IntelLookupStatus.SUCCESS:
            evidence_sources.append(f"RDAP ({rdap.rdap_source or 'RDAP'})")
            rdap_parts = []
            if rdap.registrar:
                rdap_parts.append(f"registrar={rdap.registrar}")
            if rdap.registration_date:
                rdap_parts.append(
                    f"registered={rdap.registration_date.date().isoformat()}"
                )
                if rdap.registration_date >= current_time - timedelta(days=30):
                    findings.potential_issues.append(
                        "Domain was registered within the last 30 days."
                    )
            if rdap.expiration_date:
                rdap_parts.append(
                    f"expires={rdap.expiration_date.date().isoformat()}"
                )
            if rdap.privacy_protected:
                rdap_parts.append("registrant=privacy-protected")
            findings.informational.append(
                "RDAP registration: " + (", ".join(rdap_parts) or "record available") + "."
            )
            if ns_dns and rdap.nameservers:
                rdap_ns = sorted({n.lower() for n in rdap.nameservers})
                ns_match = set(ns_dns) == set(rdap_ns)
                correlations.append(
                    CorrelationFinding(
                        relation_type="domain_to_nameservers",
                        summary=(
                            f"DNS and RDAP nameservers match ({', '.join(ns_dns)})."
                            if ns_match
                            else f"DNS nameservers ({', '.join(ns_dns)}) differ from RDAP ({', '.join(rdap_ns)})."
                        ),
                        sources=[dns.source, rdap.rdap_source or "RDAP"],
                    )
                )
        elif rdap.status != IntelLookupStatus.DISABLED:
            missing_unavailable.append(f"RDAP: {rdap.status.value}")
            findings.unavailable.append(f"RDAP registration data is {rdap.status.value}.")

    # Correlate TLS
    if target_type != "ip":
        if tls.status in {IntelLookupStatus.SUCCESS, IntelLookupStatus.PARTIAL}:
            evidence_sources.append("TLS-Inspector")
            if tls.san_names:
                correlations.append(
                    CorrelationFinding(
                        relation_type="domain_to_certificate",
                        summary=(
                            f"TLS certificate SANs include {', '.join(tls.san_names[:6])}"
                            + (f" (issuer: {tls.issuer})" if tls.issuer else "")
                            + "."
                        ),
                        sources=["TLS-Inspector"],
                    )
                )
            if tls.expired:
                findings.suspicious.append("TLS certificate is expired.")
            elif tls.nearing_expiration:
                findings.potential_issues.append(
                    "TLS certificate is nearing expiration (within 30 days)."
                )
            if tls.hostname_mismatch:
                findings.suspicious.append(
                    "TLS certificate hostname does not match the inspected domain."
                )
            if tls.chain_valid is False and not tls.expired and not tls.hostname_mismatch:
                findings.suspicious.append(
                    "TLS certificate chain verification failed."
                )
            if tls.verified and not tls.expired and not tls.hostname_mismatch:
                findings.informational.append(
                    f"TLS certificate verified ({tls.tls_version or 'TLS'}, "
                    f"issuer={tls.issuer or 'Unknown'})."
                )
        else:
            missing_unavailable.append(f"TLS: {tls.status.value}")
            findings.unavailable.append(
                f"TLS inspection status: {tls.status.value}"
                + (f" ({tls.error_message})" if tls.error_message else ".")
            )

    if dns.status not in {IntelLookupStatus.SUCCESS, IntelLookupStatus.PARTIAL}:
        missing_unavailable.append(f"DNS: {dns.status.value}")
        findings.unavailable.append(
            f"DNS lookup status: {dns.status.value}"
            + (f" ({dns.error_message})" if dns.error_message else ".")
        )

    # Threat intelligence findings (deduplicated by provider+target)
    seen_threat_keys: set[tuple[str, str]] = set()
    for res in threat_results:
        key = (res.provider_name.casefold(), res.target)
        if key in seen_threat_keys:
            continue
        seen_threat_keys.add(key)
        if res.provider_status == ProviderStatus.SUCCESS:
            evidence_sources.append(f"{res.provider_name} ({res.target})")
            if res.malicious and res.malicious > 0:
                findings.confirmed_malicious.append(
                    f"{res.provider_name} reported {res.malicious} malicious "
                    f"detection(s) for {res.target}."
                )
            if res.suspicious and res.suspicious > 0:
                findings.suspicious.append(
                    f"{res.provider_name} reported {res.suspicious} suspicious "
                    f"detection(s) for {res.target}."
                )
            if res.reputation is not None and res.reputation < 0:
                findings.suspicious.append(
                    f"{res.provider_name} reported negative reputation ({res.reputation}) for {res.target}."
                )
            if res.malicious == 0 and res.suspicious == 0:
                findings.informational.append(
                    f"{res.provider_name} reported 0 malicious/suspicious detections "
                    f"for {res.target} (not proof of safety)."
                )
        else:
            missing_unavailable.append(
                f"{res.provider_name} ({res.target}): {res.provider_status.value}"
            )
            findings.unavailable.append(
                f"{res.provider_name} for {res.target}: {res.provider_status.value}."
            )

    # Base risk assessment uses existing M1-M7 assess_risk on primary target results
    primary_results = [
        res for res in threat_results if res.target == normalized_target
    ] or threat_results
    base_assessment = assess_risk(
        primary_results,
        expected_sources=expected_threat_sources,
        now=current_time,
    )

    # Merge M8 TLS / restricted-DNS risk signals without double-counting or marking safe
    adjusted_score = base_assessment.risk_score
    adjusted_category = base_assessment.category
    reasons = list(base_assessment.reasons)

    tls_or_dns_signal_score = _m8_signal_score(
        restricted_dns_ips=restricted_dns_ips,
        tls=tls,
        reasons=reasons,
    )
    if tls_or_dns_signal_score is not None and (
        adjusted_score is None or tls_or_dns_signal_score > adjusted_score
    ):
        adjusted_score = tls_or_dns_signal_score
        adjusted_category = _score_to_category(adjusted_score)

    final_assessment = RiskAssessment(
        risk_score=adjusted_score,
        category=adjusted_category,
        confidence=_compute_m8_confidence(
            base_assessment.confidence,
            evidence_sources=evidence_sources,
            adjusted_category=adjusted_category,
        ),
        reasons=reasons,
        evidence_summary=(
            f"{len(evidence_sources)} intelligence source observation(s) recorded; "
            + base_assessment.evidence_summary
        ),
        missing_sources=missing_unavailable,
    )

    recommended = _build_recommendations(
        adjusted_category,
        findings=findings,
        missing_unavailable=missing_unavailable,
    )
    return (
        correlations,
        findings,
        final_assessment,
        list(dict.fromkeys(evidence_sources)),
        list(dict.fromkeys(missing_unavailable)),
        recommended,
    )


def _m8_signal_score(
    *,
    restricted_dns_ips: list[str],
    tls: TlsIntelligence,
    reasons: list[str],
) -> int | None:
    signals: list[int] = []
    if restricted_dns_ips:
        signals.append(60)
        reasons.append(
            "DNS resolved to non-public/restricted IP addresses; potential internal exposure or DNS rebinding."
        )
    if tls.expired:
        signals.append(55)
        reasons.append("TLS certificate is expired.")
    if tls.hostname_mismatch:
        signals.append(65)
        reasons.append("TLS certificate hostname mismatch detected.")
    if tls.chain_valid is False and not tls.expired and not tls.hostname_mismatch:
        signals.append(50)
        reasons.append("TLS certificate chain verification failed.")
    return max(signals) if signals else None


def _score_to_category(score: int) -> RiskCategory:
    if score >= 90:
        return RiskCategory.CRITICAL
    if score >= 70:
        return RiskCategory.HIGH
    if score >= 40:
        return RiskCategory.MEDIUM
    return RiskCategory.LOW


def _compute_m8_confidence(
    base_confidence: ConfidenceLevel,
    *,
    evidence_sources: list[str],
    adjusted_category: RiskCategory,
) -> ConfidenceLevel:
    if adjusted_category == RiskCategory.UNKNOWN:
        return ConfidenceLevel.LOW
    if base_confidence != ConfidenceLevel.LOW:
        return base_confidence
    if len(evidence_sources) >= 3:
        return ConfidenceLevel.MEDIUM
    return ConfidenceLevel.LOW


def _build_recommendations(
    category: RiskCategory,
    *,
    findings: CategorizedFindings,
    missing_unavailable: list[str],
) -> list[str]:
    actions: list[str] = []
    if category in (RiskCategory.CRITICAL, RiskCategory.HIGH):
        actions.append(
            "Block or isolate interaction with the target and escalate for incident triage."
        )
    elif category == RiskCategory.MEDIUM:
        actions.append(
            "Investigate suspicious certificate, DNS, or provider signals before trusting this asset."
        )
    elif category == RiskCategory.LOW:
        actions.append(
            "No malicious indicators were observed; continue routine monitoring (zero detections do not prove safety)."
        )
    else:
        actions.append(
            "Intelligence is insufficient; verify the target manually and do not treat it as safe."
        )
    if findings.potential_issues:
        actions.append(
            "Review potential hygiene issues (e.g., certificate expiration window or recent domain registration)."
        )
    if missing_unavailable:
        actions.append(
            "Re-run failed or unauthorized checks (such as active TLS inspection if authorized) for fuller coverage."
        )
    return actions
