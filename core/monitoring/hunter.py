from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.monitoring.models import (
    AlertSeverity,
    AssetBaseline,
    AssetChange,
    BaselineSnapshot,
    CorrelationConfidence,
    ThreatDetection,
    ThreatHuntingRule,
)
from core.unified_intel.entities import sanitize_payload_dict

_CONF_RANK: dict[str, int] = {
    "INSUFFICIENT": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CONFIRMED": 4,
}

_ALLOWED_CONDITION_KEYS = frozenset(
    {
        "change_types_any",
        "min_change_matches",
        "min_kev_count",
        "min_high_cvss_count",
        "min_secret_fingerprints",
        "min_repo_findings",
        "min_supply_chain_warnings",
        "min_deprecated_packages",
        "require_multiple_subsystems",
        "min_historical_infra_changes",
    }
)


def validate_rule_conditions(conditions: dict[str, Any]) -> dict[str, Any]:
    """Validate declarative hunting rule conditions; forbid arbitrary code or unknown operators."""
    if not isinstance(conditions, dict) or not conditions:
        raise ValueError("Rule conditions must be a non-empty JSON object.")
    unknown = set(conditions) - _ALLOWED_CONDITION_KEYS
    if unknown:
        raise ValueError(f"Unsupported rule condition keys: {', '.join(sorted(unknown))}.")
    clean: dict[str, Any] = {}
    if "change_types_any" in conditions:
        vals = conditions["change_types_any"]
        if not isinstance(vals, list) or not all(isinstance(x, str) and len(x) <= 64 for x in vals):
            raise ValueError("change_types_any must be a list of change type identifiers.")
        clean["change_types_any"] = vals[:30]
    for int_key in (
        "min_change_matches",
        "min_kev_count",
        "min_high_cvss_count",
        "min_secret_fingerprints",
        "min_repo_findings",
        "min_supply_chain_warnings",
        "min_deprecated_packages",
        "min_historical_infra_changes",
    ):
        if int_key in conditions:
            v = conditions[int_key]
            if not isinstance(v, int) or isinstance(v, bool) or v < 1 or v > 1000:
                raise ValueError(f"{int_key} must be an integer between 1 and 1000.")
            clean[int_key] = v
    if "require_multiple_subsystems" in conditions:
        v = conditions["require_multiple_subsystems"]
        if not isinstance(v, bool):
            raise ValueError("require_multiple_subsystems must be boolean.")
        clean["require_multiple_subsystems"] = v
    return clean


def default_builtin_hunting_rules(*, now: datetime | None = None) -> list[ThreatHuntingRule]:
    """Return 12 deterministic built-in M14 threat hunting rules."""
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    specs: list[tuple[str, str, str, str, AlertSeverity, CorrelationConfidence, dict[str, Any], list[str], str]] = [
        (
            "HUNT-DNS-001",
            "Suspicious DNS Record Mutation",
            "Detects unexpected NS, MX, CNAME, A, or AAAA DNS record changes against asset baseline.",
            "dns_integrity",
            "MEDIUM",
            "HIGH",
            {"change_types_any": ["dns_ns_changed", "dns_mx_changed", "dns_cname_changed", "dns_a_changed", "dns_aaaa_changed"]},
            ["M8"],
            "Verify DNS record change against approved change-control tickets and registrar audit logs.",
        ),
        (
            "HUNT-ASN-002",
            "Unexpected Autonomous System Shift",
            "Detects when a monitored domain or IP resolves inside a previously unobserved ASN.",
            "infrastructure_drift",
            "HIGH",
            "HIGH",
            {"change_types_any": ["asn_changed", "ip_resolution_changed"]},
            ["M8"],
            "Confirm hosting/CDN migration with infrastructure owners and check for DNS hijacking.",
        ),
        (
            "HUNT-TLS-003",
            "Certificate & SAN Expansion",
            "Flags new TLS certificate fingerprints, issuer changes, or unexpected SAN additions.",
            "certificate_intel",
            "MEDIUM",
            "HIGH",
            {"change_types_any": ["tls_cert_changed", "tls_issuer_changed", "tls_san_added"]},
            ["M8"],
            "Inspect newly issued certificate transparency entries and confirm authorized certificate issuance.",
        ),
        (
            "HUNT-SUB-004",
            "Unexpected Subdomain or Endpoint Exposure",
            "Identifies newly observed subdomains, public URLs, or static JavaScript API endpoints.",
            "attack_surface",
            "MEDIUM",
            "MEDIUM",
            {"change_types_any": ["subdomain_added", "js_endpoint_added"]},
            ["M9"],
            "Verify ownership of newly discovered subdomains/endpoints and review public exposure.",
        ),
        (
            "HUNT-CVE-005",
            "New High-Risk CVE Exposure",
            "Detects newly matched CVEs or CVSS >= 7.0 vulnerabilities impacting monitored assets.",
            "vulnerability",
            "HIGH",
            "MEDIUM",
            {"min_high_cvss_count": 1, "change_types_any": ["cve_added", "vuln_confidence_upgraded"]},
            ["M10", "M12"],
            "Review affected software version evidence and schedule patch remediation.",
        ),
        (
            "HUNT-KEV-006",
            "CISA KEV Active Exploitation Match",
            "Flags any monitored software/dependency matching a CISA Known Exploited Vulnerability.",
            "kev_exploitation",
            "CRITICAL",
            "HIGH",
            {"min_kev_count": 1},
            ["M10", "M12"],
            "Prioritize emergency mitigation or patching per CISA KEV remediation guidance.",
        ),
        (
            "HUNT-DEP-007",
            "Newly Vulnerable Dependency Change",
            "Flags newly added dependencies or version shifts paired with newly detected CVEs.",
            "dependency_risk",
            "HIGH",
            "HIGH",
            {"change_types_any": ["dependency_added", "dependency_version_changed"]},
            ["M12"],
            "Audit dependency lockfile updates and review vulnerable dependency paths.",
        ),
        (
            "HUNT-SUP-008",
            "Suspicious Package Metadata & Supply-Chain Warning",
            "Detects deprecated/yanked dependency packages or supply-chain anomaly indicators.",
            "supply_chain",
            "HIGH",
            "MEDIUM",
            {"min_supply_chain_warnings": 1},
            ["M12"],
            "Inspect package maintainer/registry changes and verify dependency provenance.",
        ),
        (
            "HUNT-SEC-009",
            "Exposed Secret Fingerprint Detected",
            "Detects cryptographic secret fingerprints without storing or transmitting plaintext secret values.",
            "secret_exposure",
            "CRITICAL",
            "HIGH",
            {"min_secret_fingerprints": 1},
            ["M11", "M12"],
            "Rotate suspected credentials immediately via secret management controls and purge commit history if needed.",
        ),
        (
            "HUNT-REPO-010",
            "Unexpected Repository Static Security Finding",
            "Detects newly introduced repository security findings, modified sensitive files, or visibility shifts.",
            "repository_security",
            "HIGH",
            "HIGH",
            {"min_repo_findings": 1},
            ["M11"],
            "Inspect highlighted repository files and CI/CD workflow permissions manually.",
        ),
        (
            "HUNT-CORR-011",
            "Multi-Subsystem Suspicious Convergence",
            "Correlates changes or risk indicators appearing concurrently across multiple DELTA subsystems.",
            "cross_source_correlation",
            "HIGH",
            "MEDIUM",
            {"require_multiple_subsystems": True},
            ["M8", "M9", "M10", "M11", "M12", "M13"],
            "Escalate to an M13 unified investigation to correlate infrastructure, software, and repository context.",
        ),
        (
            "HUNT-CHURN-012",
            "Repeated Infrastructure Churn",
            "Flags repeated DNS/IP/ASN changes observed across recent historical monitoring executions.",
            "infrastructure_drift",
            "MEDIUM",
            "MEDIUM",
            {"min_historical_infra_changes": 3},
            ["M8"],
            "Review historical baseline sequence for fast-flux behavior or unstable DNS administration.",
        ),
    ]
    return [
        ThreatHuntingRule(
            rule_id=rid,
            tenant_scope="global",
            name=name,
            description=desc,
            category=cat,
            severity=sev,
            enabled=True,
            rule_version=1,
            min_confidence=conf,
            conditions=conds,
            data_sources=sources,
            recommended_action=rec,
            is_builtin=True,
            created_at=ts,
            updated_at=ts,
        )
        for rid, name, desc, cat, sev, conf, conds, sources, rec in specs
    ]


def evaluate_hunting_rules(
    *,
    tenant_scope: str,
    asset_id: str | None,
    execution_id: str | None,
    hunt_id: str | None,
    rules: Sequence[ThreatHuntingRule],
    snapshot: BaselineSnapshot,
    changes: Sequence[AssetChange],
    historical_changes: Sequence[AssetChange] = (),
    source_refs: dict[str, str] | None = None,
    detected_at: datetime | None = None,
) -> list[ThreatDetection]:
    """Safely evaluate enabled deterministic rules against current snapshot & baseline changes."""
    now = (detected_at or datetime.now(UTC)).astimezone(UTC)
    refs = source_refs or {}
    change_types_present = {c.change_type for c in changes}
    kev_cves = [cid for cid, meta in snapshot.vulnerabilities.items() if meta.get("kev_listed")]
    high_cves = [
        cid
        for cid, meta in snapshot.vulnerabilities.items()
        if isinstance(meta.get("cvss_score"), (int, float)) and float(meta["cvss_score"]) >= 7.0
    ]
    secret_fps = list(snapshot.secret_fingerprints.keys())
    repo_findings = list(snapshot.repo_finding_ids)
    supply_warnings = list(snapshot.supply_chain_finding_ids)
    deprecated_pkgs = list(snapshot.deprecated_packages)
    infra_history_count = sum(
        1
        for c in list(changes) + list(historical_changes)
        if c.change_type in {"dns_a_changed", "dns_aaaa_changed", "dns_ns_changed", "ip_resolution_changed", "asn_changed"}
    )
    active_change_subsystems = {c.source_subsystem for c in changes}
    risk_subsystems: set[str] = set(active_change_subsystems)
    if kev_cves or high_cves:
        risk_subsystems.add("M10")
    if secret_fps or supply_warnings:
        risk_subsystems.add("M12")
    if repo_findings:
        risk_subsystems.add("M11")

    detections: list[ThreatDetection] = []
    seen_dedups: set[str] = set()

    for rule in rules:
        if not rule.enabled:
            continue
        cond = rule.conditions
        evidence: list[dict[str, Any]] = []
        matched = True

        if "change_types_any" in cond:
            wanted = set(cond["change_types_any"])
            matched_changes = [c for c in changes if c.change_type in wanted]
            min_m = int(cond.get("min_change_matches", 1))
            if len(matched_changes) < min_m and not (
                "min_high_cvss_count" in cond
                and len(high_cves) >= int(cond["min_high_cvss_count"])
            ):
                matched = False
            for c in matched_changes[:5]:
                evidence.append(
                    {
                        "source": c.source_subsystem,
                        "ref": c.evidence_ref,
                        "change_type": c.change_type,
                        "summary": c.new_summary[:200],
                    }
                )

        if matched and "min_kev_count" in cond:
            if len(kev_cves) < int(cond["min_kev_count"]):
                matched = False
            else:
                evidence.append({"source": "M10", "ref": refs.get("M10", "cve:kev"), "kev_cves": sorted(kev_cves)[:10]})

        if matched and "min_high_cvss_count" in cond:
            if len(high_cves) < int(cond["min_high_cvss_count"]):
                matched = False
            else:
                evidence.append({"source": "M10", "ref": refs.get("M10", "cve:cvss"), "high_cvss_cves": sorted(high_cves)[:10]})

        if matched and "min_secret_fingerprints" in cond:
            if len(secret_fps) < int(cond["min_secret_fingerprints"]):
                matched = False
            else:
                evidence.append(
                    {
                        "source": "M12",
                        "ref": refs.get("M12", "secrets:hmac"),
                        "fingerprints": [fp[:12] for fp in sorted(secret_fps)[:10]],
                    }
                )

        if matched and "min_repo_findings" in cond:
            if len(repo_findings) < int(cond["min_repo_findings"]):
                matched = False
            else:
                evidence.append({"source": "M11", "ref": refs.get("M11", "repo:static"), "findings": repo_findings[:8]})

        if matched and "min_supply_chain_warnings" in cond:
            if len(supply_warnings) < int(cond["min_supply_chain_warnings"]):
                matched = False
            else:
                evidence.append({"source": "M12", "ref": refs.get("M12", "supply_chain"), "warnings": supply_warnings[:8]})

        if matched and "min_deprecated_packages" in cond:
            if len(deprecated_pkgs) < int(cond["min_deprecated_packages"]):
                matched = False
            else:
                evidence.append({"source": "M12", "ref": refs.get("M12", "deprecated"), "packages": deprecated_pkgs[:8]})

        if matched and cond.get("require_multiple_subsystems"):
            if len(risk_subsystems) < 2:
                matched = False
            else:
                evidence.append({"subsystems": sorted(risk_subsystems), "change_types": sorted(change_types_present)[:8]})

        if matched and "min_historical_infra_changes" in cond:
            if infra_history_count < int(cond["min_historical_infra_changes"]):
                matched = False
            else:
                evidence.append({"source": "M8", "infra_change_events": infra_history_count})

        if not matched or not evidence:
            continue

        # Derive confidence from supporting evidence, checking rule min_confidence
        ev_conf: CorrelationConfidence = "HIGH" if any(
            k in change_types_present for k in ("kev_added", "secret_fingerprint_added", "asn_changed")
        ) or kev_cves or secret_fps else "MEDIUM"
        if _CONF_RANK.get(ev_conf, 0) < _CONF_RANK.get(rule.min_confidence, 0):
            ev_conf = rule.min_confidence

        dedup_key = f"rule:{rule.rule_id}:{asset_id or hunt_id or 'adhoc'}"
        if dedup_key in seen_dedups:
            continue
        seen_dedups.add(dedup_key)

        detections.append(
            ThreatDetection(
                detection_id=f"det-{uuid4().hex[:16]}",
                tenant_scope=tenant_scope,
                asset_id=asset_id,
                execution_id=execution_id,
                hunt_id=hunt_id,
                detection_kind="rule_match",
                rule_id=rule.rule_id,
                title=rule.name,
                category=rule.category,
                severity=rule.severity,
                confidence=ev_conf,
                explanation=(
                    f"Rule {rule.rule_id} matched deterministic telemetry across "
                    f"{', '.join(rule.data_sources)}."
                ),
                evidence=sanitize_payload_dict(evidence),
                recommended_action=rule.recommended_action,
                dedup_key=dedup_key,
                detected_at=now,
            )
        )

    return detections


def detect_explainable_anomalies(
    *,
    tenant_scope: str,
    asset_id: str | None,
    execution_id: str | None,
    hunt_id: str | None,
    curr_snapshot: BaselineSnapshot,
    changes: Sequence[AssetChange],
    historical_baselines: Sequence[AssetBaseline] = (),
    detected_at: datetime | None = None,
) -> list[ThreatDetection]:
    """Produce explainable baseline-comparison anomalies separate from confirmed threat detections."""
    now = (detected_at or datetime.now(UTC)).astimezone(UTC)
    anomalies: list[ThreatDetection] = []

    def add_anomaly(
        *,
        anomaly_type: str,
        title: str,
        severity: AlertSeverity,
        confidence: CorrelationConfidence,
        explanation: str,
        evidence: list[dict[str, Any]],
        action: str,
    ) -> None:
        anomalies.append(
            ThreatDetection(
                detection_id=f"anom-{uuid4().hex[:16]}",
                tenant_scope=tenant_scope,
                asset_id=asset_id,
                execution_id=execution_id,
                hunt_id=hunt_id,
                detection_kind="anomaly",
                rule_id=anomaly_type,
                title=title,
                category="anomaly",
                severity=severity,
                confidence=confidence,
                explanation=(
                    f"{explanation} Note: Anomalies indicate unusual drift and do not automatically establish malicious intent."
                ),
                evidence=sanitize_payload_dict(evidence),
                recommended_action=action,
                dedup_key=f"anom:{anomaly_type}:{asset_id or hunt_id or 'adhoc'}",
                detected_at=now,
            )
        )

    # 1. Sudden burst of baseline changes in a single cycle
    if len(changes) >= 5:
        add_anomaly(
            anomaly_type="ANOM-CHANGE-BURST",
            title="High Change-Rate Burst Compared to Baseline",
            severity="MEDIUM",
            confidence="MEDIUM",
            explanation=f"Observed {len(changes)} distinct baseline diffs in one monitoring cycle.",
            evidence=[{"change_count": len(changes), "types": [c.change_type for c in changes[:8]]}],
            action="Review whether a planned deployment or infrastructure migration explains multiple simultaneous changes.",
        )

    # 2. Large expansion in discovered subdomains/endpoints compared to prior baseline
    if historical_baselines:
        prev = historical_baselines[0].snapshot
        if (
            "M9" in prev.available_subsystems
            and "M9" in curr_snapshot.available_subsystems
            and len(prev.subdomains) > 0
            and len(curr_snapshot.subdomains) >= max(prev.subdomains.__len__() + 5, prev.subdomains.__len__() * 2)
        ):
            add_anomaly(
                anomaly_type="ANOM-SURFACE-SPIKE",
                title="Unusual Expansion in Discovered Subdomains",
                severity="MEDIUM",
                confidence="MEDIUM",
                explanation=(
                    f"Subdomain count grew from {len(prev.subdomains)} in baseline v{historical_baselines[0].version} "
                    f"to {len(curr_snapshot.subdomains)}."
                ),
                evidence=[{"previous_count": len(prev.subdomains), "current_count": len(curr_snapshot.subdomains)}],
                action="Confirm newly observed DNS entries represent authorized services.",
            )

        # 3. Sudden jump in vulnerable CVEs vs previous baseline
        if (
            len(curr_snapshot.vulnerabilities) >= len(prev.vulnerabilities) + 3
        ):
            add_anomaly(
                anomaly_type="ANOM-VULN-SPIKE",
                title="Sudden Increase in Matched Vulnerability Observations",
                severity="HIGH",
                confidence="MEDIUM",
                explanation=(
                    f"Matched CVE count jumped from {len(prev.vulnerabilities)} to {len(curr_snapshot.vulnerabilities)}."
                ),
                evidence=[{"previous_cves": len(prev.vulnerabilities), "current_cves": len(curr_snapshot.vulnerabilities)}],
                action="Inspect newly matched software/dependency versions for patch applicability.",
            )

        # 4. Dependency churn anomaly
        if (
            "M12" in prev.available_subsystems
            and "M12" in curr_snapshot.available_subsystems
            and len(curr_snapshot.dependencies) >= len(prev.dependencies) + 5
        ):
            add_anomaly(
                anomaly_type="ANOM-DEPENDENCY-CHURN",
                title="Unusual Repository Dependency Growth",
                severity="LOW",
                confidence="MEDIUM",
                explanation=(
                    f"Tracked dependency entries increased from {len(prev.dependencies)} to {len(curr_snapshot.dependencies)}."
                ),
                evidence=[{"prev_deps": len(prev.dependencies), "curr_deps": len(curr_snapshot.dependencies)}],
                action="Verify lockfile pull requests and inspect newly introduced transitive packages.",
            )

    return anomalies
