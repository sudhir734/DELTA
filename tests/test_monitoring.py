from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from bot.monitoring import (
    hunt_command,
    hunt_status_command,
    monitor_ack_command,
    monitor_add_command,
    monitor_alerts_command,
    monitor_history_command,
    monitor_list_command,
    monitor_profiles_command,
    monitor_remove_command,
    monitor_report_command,
    monitor_scan_command,
    monitor_status_command,
)
from core.dependency_intel.models import (
    DependencyGraphStats,
    DependencyIntelReport,
    DependencyNode,
    DependencyVulnerabilityMatch,
    SecretIntelFinding,
    SupplyChainFinding,
)
from core.discovery.models import DiscoveredAsset, DiscoveryReport, DiscoverySubdomain
from core.domain_intel.models import (
    CategorizedFindings,
    DnsIntelligence,
    DnsRecord,
    DomainIntelReport,
    IntelLookupStatus,
    IpIntelligence,
    RdapIntelligence,
    TlsIntelligence,
)
from core.models import ConfidenceLevel, RiskCategory
from core.monitoring.alerts import evaluate_alert_for_detection
from core.monitoring.assets import normalize_monitored_asset_target
from core.monitoring.baselines import build_baseline_snapshot
from core.monitoring.change_detector import detect_baseline_changes
from core.monitoring.hunter import (
    default_builtin_hunting_rules,
    detect_explainable_anomalies,
    evaluate_hunting_rules,
    validate_rule_conditions,
)
from core.monitoring.models import MonitoringJob, ThreatDetection
from core.monitoring.service import ContinuousMonitoringService
from core.repo_scanner.models import (
    RepoFileHashResult,
    RepoFinding,
    RepoMetadata,
    RepoRiskSummary,
    RepoScanReport,
)
from core.runtime import build_runtime
from core.vulnerabilities.models import (
    CveRecord,
    CvssMetrics,
    EpssMetrics,
    KevEntry,
    PriorityBreakdown,
    SoftwareObservation,
    VulnerabilityAssessmentReport,
    VulnerabilityFinding,
)
from database.monitoring_repository import DuplicateMonitoringJobError


def _settings(base_dir: Path, *, max_jobs: int = 5) -> Settings:
    return Settings(
        telegram_bot_token="123456:TESTTOKEN",
        max_requests_per_minute=20,
        virustotal_api_key=None,
        virustotal_timeout_seconds=5.0,
        database_path=base_dir / "delta_test.sqlite3",
        n8n_webhook_url="https://n8n.example/webhook/delta/scan-event",
        n8n_webhook_secret="shared-webhook-secret",
        n8n_monitoring_webhook_url="https://n8n.example/webhook/delta/monitoring-event",
        n8n_monitoring_webhook_secret="mon-webhook-secret",
        delta_api_keys=("alpha-secret-key", "beta-secret-key"),
        reports_dir=base_dir / "reports",
        monitoring_enabled=True,
        monitoring_workers=2,
        monitoring_max_assets_per_tenant=5,
        monitoring_max_jobs_per_tenant=max_jobs,
        monitoring_max_execution_seconds=30,
        monitoring_default_interval_hours=12,
        monitoring_max_provider_requests=10,
        monitoring_alert_cooldown_minutes=60,
        monitoring_max_retries=2,
    )


def test_asset_normalization_ssrf_and_ownership_validation() -> None:
    """Verify M14 normalizes all supported asset types and blocks restricted/SSRF inputs."""
    assert normalize_monitored_asset_target("EXAMPLE.COM.") == ("domain", "example.com", "example.com")
    assert normalize_monitored_asset_target("2001:4860:4860:0000:0000:0000:0000:8888") == (
        "ipv6",
        "2001:4860:4860::8888",
        "2001:4860:4860::8888",
    )
    assert normalize_monitored_asset_target("https://github.com/Acme/Portal")[0] == "repository"
    assert normalize_monitored_asset_target("as15169") == ("asn", "AS15169", "AS15169")
    assert normalize_monitored_asset_target("pypi:Requests")[0] == "software_package"
    assert normalize_monitored_asset_target("Acme Security Labs", explicit_type="organization")[0] == "organization"

    for bad in (
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "http://localhost:8080/admin",
        "https://user:pass@example.com/",
        "",
    ):
        with pytest.raises(ValueError):
            normalize_monitored_asset_target(bad)


def test_baseline_diff_ignores_missing_subsystems_and_detects_cross_milestone_changes() -> None:
    """Verify deterministic diffs across M8-M12 and confirm failed providers never report false removals."""
    t0 = datetime(2026, 12, 18, 2, 0, tzinfo=UTC)
    t1 = t0 + timedelta(hours=6)

    m8_v1 = DomainIntelReport(
        scan_id="m8-v1",
        submitted_target="example.com",
        normalized_target="example.com",
        target_type="domain",
        scan_status="completed",
        resolved_ips=["93.184.216.34"],
        dns=DnsIntelligence(
            status=IntelLookupStatus.SUCCESS,
            records=[
                DnsRecord(record_type="A", name="example.com", value="93.184.216.34"),
                DnsRecord(record_type="NS", name="example.com", value="ns1.example.net"),
            ],
            resolved_ipv4=["93.184.216.34"],
            source="DoH",
            retrieved_at=t0,
        ),
        ip_intelligence=[IpIntelligence(ip_address="93.184.216.34", ip_version=4, ip_type="public", asn="AS15133", status=IntelLookupStatus.SUCCESS, source="RDAP", retrieved_at=t0)],
        rdap=RdapIntelligence(status=IntelLookupStatus.SUCCESS, domain="example.com", retrieved_at=t0),
        tls=TlsIntelligence(status=IntelLookupStatus.SUCCESS, authorized=True, fingerprint_sha256="a" * 64, issuer="CA1", san_names=["example.com"], retrieved_at=t0),
        risk_score=10,
        risk_category=RiskCategory.LOW,
        confidence=ConfidenceLevel.HIGH,
        findings=CategorizedFindings(),
        risk_explanation="baseline",
        scan_timestamp=t0,
    )
    m9_v1 = DiscoveryReport(
        discovery_id="m9-v1",
        submitted_target="example.com",
        root_domain="example.com",
        discovery_status="completed",
        subdomains=[DiscoverySubdomain(hostname="www.example.com", root_domain="example.com", sources=["crt.sh"])],
        started_at=t0,
        completed_at=t0,
    )
    m10_v1 = VulnerabilityAssessmentReport(
        assessment_id="m10-v1",
        target="example.com",
        assessment_status="completed",
        findings=[
            VulnerabilityFinding(
                cve=CveRecord(cve_id="CVE-2023-44487", cvss=CvssMetrics(score=7.5, severity="HIGH"), epss=EpssMetrics(epss_score=0.20), kev=KevEntry(listed=False), retrieved_at=t0),
                asset_identifier="example.com",
                software=SoftwareObservation(asset_identifier="example.com", product="nginx", evidence_source="passive_tech"),
                match_confidence="possible_technology_match",
                match_reason="tech hint",
                priority=PriorityBreakdown(cvss_component=20.0, epss_component=5.0, kev_component=0.0, asset_importance_component=2.0, delta_context_component=0.0, confidence_multiplier=0.5, raw_total=27.0, delta_priority_score=20, delta_priority_level="LOW", explanation="baseline"),
            )
        ],
        started_at=t0,
        completed_at=t0,
    )
    m11_v1 = RepoScanReport(
        scan_id="m11-v1",
        submitted_target="acme/app",
        owner="acme",
        repo_name="app",
        full_name="acme/app",
        canonical_url="https://github.com/acme/app",
        scan_status="completed",
        metadata=RepoMetadata(full_name="acme/app", owner="acme", name="app", default_branch="main", visibility="public", archived=False, retrieved_at=t0),
        file_hashes=[RepoFileHashResult(file_path="app.py", sha256="1" * 64, reputation_status="unknown", checked_at=t0)],
        risk_summary=RepoRiskSummary(risk_score=10, risk_category=RiskCategory.LOW, confidence=ConfidenceLevel.HIGH, explanation="ok"),
        started_at=t0,
        completed_at=t0,
    )
    m12_v1 = DependencyIntelReport(
        scan_id="m12-v1",
        submitted_target="acme/app",
        owner="acme",
        repo_name="app",
        full_name="acme/app",
        canonical_url="https://github.com/acme/app",
        scan_status="completed",
        graph_stats=DependencyGraphStats(direct_count=1, total_nodes=1),
        nodes=[DependencyNode(node_id="npm:lodash:4.17.20:package.json", ecosystem="npm", package_name="lodash", normalized_name="lodash", declared_version="4.17.20", resolved_version="4.17.20", source_manifest="package.json", evidence="package.json")],
        secrets=[
            SecretIntelFinding(
                secret_type="github_pat",
                provider="GitHub",
                file_path=".env",
                line_number=1,
                rule_id="SEC-GH",
                severity="CRITICAL",
                confidence="HIGH",
                masked_evidence="ghp_****9999",
                hmac_fingerprint="fp_old_secret_1234",
                exposure_context="dotenv_file",
                first_seen_at=t0,
                local_validation="format_matched_locally",
                remediation="Revoke token",
            )
        ],
        started_at=t0,
        completed_at=t0,
    )

    snap1, _refs1, _ = build_baseline_snapshot(
        asset_id="ast-1",
        tenant_scope="api:alpha",
        m8_report=m8_v1,
        m9_report=m9_v1,
        m10_report=m10_v1,
        m11_report=m11_v1,
        m12_report=m12_v1,
        observed_at=t0,
    )

    # First verify: if M8 and M9 fail completely on run 2 (omitted / scan_status="failed"), ZERO false removals appear!
    m8_failed = m8_v1.model_copy(update={"scan_status": "failed"})
    snap_partial, refs_partial, _ = build_baseline_snapshot(
        asset_id="ast-1",
        tenant_scope="api:alpha",
        m8_report=m8_failed,
        m9_report=None,
        observed_at=t1,
    )
    false_diffs = detect_baseline_changes(
        asset_id="ast-1",
        tenant_scope="api:alpha",
        execution_id="exe-fail",
        prev_snapshot=snap1,
        curr_snapshot=snap_partial,
        prev_version=1,
        curr_version=2,
        source_refs=refs_partial,
        detected_at=t1,
    )
    assert false_diffs == []

    # Now verify real changes across M8-M12 trigger cleanly without leaking raw secrets
    m8_v2 = DomainIntelReport(
        scan_id="m8-v2",
        submitted_target="example.com",
        normalized_target="example.com",
        target_type="domain",
        scan_status="completed",
        resolved_ips=["198.51.100.77"],
        dns=DnsIntelligence(
            status=IntelLookupStatus.SUCCESS,
            records=[
                DnsRecord(record_type="A", name="example.com", value="198.51.100.77"),
                DnsRecord(record_type="NS", name="example.com", value="ns99.evil.net"),
            ],
            resolved_ipv4=["198.51.100.77"],
            source="DoH",
            retrieved_at=t1,
        ),
        ip_intelligence=[IpIntelligence(ip_address="198.51.100.77", ip_version=4, ip_type="public", asn="AS64512", status=IntelLookupStatus.SUCCESS, source="RDAP", retrieved_at=t1)],
        rdap=RdapIntelligence(status=IntelLookupStatus.SUCCESS, domain="example.com", retrieved_at=t1),
        tls=TlsIntelligence(status=IntelLookupStatus.SUCCESS, authorized=True, fingerprint_sha256="b" * 64, issuer="CA2", san_names=["example.com", "shadow.example.com"], retrieved_at=t1),
        risk_score=65,
        risk_category=RiskCategory.HIGH,
        confidence=ConfidenceLevel.HIGH,
        findings=CategorizedFindings(),
        risk_explanation="changed infra",
        scan_timestamp=t1,
    )
    m9_v2 = DiscoveryReport(
        discovery_id="m9-v2",
        submitted_target="example.com",
        root_domain="example.com",
        discovery_status="completed",
        subdomains=[DiscoverySubdomain(hostname="www.example.com", root_domain="example.com", sources=["crt.sh"]), DiscoverySubdomain(hostname="admin.example.com", root_domain="example.com", sources=["crt.sh"])],
        javascript_endpoints=[
            DiscoveredAsset(
                asset_type="javascript_endpoint",
                value="/api/v2/export",
                hostname="example.com",
                discovery_source="js_extractor",
                discovered_at=t1,
                confidence="MEDIUM",
            )
        ],
        started_at=t1,
        completed_at=t1,
    )
    m10_v2 = VulnerabilityAssessmentReport(
        assessment_id="m10-v2",
        target="example.com",
        assessment_status="completed",
        findings=[
            VulnerabilityFinding(
                cve=CveRecord(cve_id="CVE-2023-44487", cvss=CvssMetrics(score=7.5, severity="HIGH"), epss=EpssMetrics(epss_score=0.92), kev=KevEntry(listed=True), retrieved_at=t1),
                asset_identifier="example.com",
                software=SoftwareObservation(asset_identifier="example.com", product="nginx", version="1.18.0", evidence_source="http_header"),
                match_confidence="confirmed_version_match",
                match_reason="confirmed",
                priority=PriorityBreakdown(cvss_component=30.0, epss_component=22.0, kev_component=20.0, asset_importance_component=5.0, delta_context_component=0.0, confidence_multiplier=1.0, raw_total=77.0, delta_priority_score=85, delta_priority_level="HIGH", explanation="kev+epss spike"),
            ),
            VulnerabilityFinding(
                cve=CveRecord(cve_id="CVE-2024-9999", cvss=CvssMetrics(score=9.8, severity="CRITICAL"), epss=EpssMetrics(epss_score=0.80), kev=KevEntry(listed=True), retrieved_at=t1),
                asset_identifier="example.com",
                software=SoftwareObservation(asset_identifier="example.com", product="nginx", version="1.18.0", evidence_source="http_header"),
                match_confidence="confirmed_version_match",
                match_reason="confirmed",
                priority=PriorityBreakdown(cvss_component=40.0, epss_component=20.0, kev_component=20.0, asset_importance_component=5.0, delta_context_component=0.0, confidence_multiplier=1.0, raw_total=85.0, delta_priority_score=95, delta_priority_level="CRITICAL", explanation="critical new cve"),
            ),
        ],
        started_at=t1,
        completed_at=t1,
    )
    m11_v2 = RepoScanReport(
        scan_id="m11-v2",
        submitted_target="acme/app",
        owner="acme",
        repo_name="app",
        full_name="acme/app",
        canonical_url="https://github.com/acme/app",
        scan_status="completed",
        metadata=RepoMetadata(full_name="acme/app", owner="acme", name="app", default_branch="release", visibility="public", archived=True, retrieved_at=t1),
        file_hashes=[RepoFileHashResult(file_path="app.py", sha256="2" * 64, reputation_status="unknown", checked_at=t1)],
        findings=[
            RepoFinding(
                rule_id="PY-EXEC",
                finding_category="code",
                title="Dynamic exec",
                severity="HIGH",
                confidence="HIGH",
                file_path="app.py",
                line_number=10,
                masked_evidence="exec(x)",
                explanation="exec",
                recommendation="avoid exec",
                analyzed_at=t1,
            )
        ],
        risk_summary=RepoRiskSummary(risk_score=72, risk_category=RiskCategory.HIGH, confidence=ConfidenceLevel.HIGH, explanation="finding"),
        started_at=t1,
        completed_at=t1,
    )
    m12_v2 = DependencyIntelReport(
        scan_id="m12-v2",
        submitted_target="acme/app",
        owner="acme",
        repo_name="app",
        full_name="acme/app",
        canonical_url="https://github.com/acme/app",
        scan_status="completed",
        graph_stats=DependencyGraphStats(direct_count=2, total_nodes=2),
        nodes=[
            DependencyNode(node_id="npm:lodash:4.17.21:package.json", ecosystem="npm", package_name="lodash", normalized_name="lodash", declared_version="4.17.21", resolved_version="4.17.21", source_manifest="package.json", evidence="package.json"),
            DependencyNode(node_id="npm:evilpkg:1.0.0:package.json", ecosystem="npm", package_name="evilpkg", normalized_name="evilpkg", declared_version="1.0.0", resolved_version="1.0.0", source_manifest="package.json", evidence="package.json"),
        ],
        vulnerabilities=[
            DependencyVulnerabilityMatch(
                node_id="npm:evilpkg:1.0.0:package.json",
                ecosystem="npm",
                package_name="evilpkg",
                resolved_version="1.0.0",
                classification="direct",
                cve_id="CVE-2024-9999",
                verdict="confirmed_version_match",
                match_confidence="confirmed_version_match",
                cvss_score=9.8,
                cvss_severity="CRITICAL",
                epss_score=0.8,
                kev_listed=True,
                delta_priority_score=95,
                delta_priority_level="CRITICAL",
                match_reason="Confirmed version match",
                remediation="Upgrade evilpkg",
            )
        ],
        secrets=[
            SecretIntelFinding(
                secret_type="aws_access_key",
                provider="AWS",
                file_path="cfg.py",
                line_number=3,
                rule_id="SEC-AWS",
                severity="HIGH",
                confidence="HIGH",
                masked_evidence="AKIA****XYZW",
                hmac_fingerprint="fp_new_secret_9999",
                exposure_context="source_code",
                first_seen_at=t1,
                local_validation="format_matched_locally",
                remediation="Rotate AWS key",
            )
        ],
        supply_chain_findings=[
            SupplyChainFinding(
                finding_id="sc-1",
                indicator_type="typosquat",
                package_name="evilpkg",
                ecosystem="npm",
                severity="HIGH",
                confidence="HIGH",
                title="Suspicious name",
                evidence="Similar package name on npm",
                explanation="typosquat",
                recommendation="verify",
            )
        ],
        started_at=t1,
        completed_at=t1,
    )

    snap2, refs2, _ = build_baseline_snapshot(
        asset_id="ast-1",
        tenant_scope="api:alpha",
        m8_report=m8_v2,
        m9_report=m9_v2,
        m10_report=m10_v2,
        m11_report=m11_v2,
        m12_report=m12_v2,
        observed_at=t1,
    )
    changes = detect_baseline_changes(
        asset_id="ast-1",
        tenant_scope="api:alpha",
        execution_id="exe-2",
        prev_snapshot=snap1,
        curr_snapshot=snap2,
        prev_version=1,
        curr_version=2,
        source_refs=refs2,
        detected_at=t1,
    )
    chg_types = {c.change_type for c in changes}
    assert {
        "dns_a_changed",
        "dns_ns_changed",
        "asn_changed",
        "tls_cert_changed",
        "tls_san_added",
        "subdomain_added",
        "js_endpoint_added",
        "kev_added",
        "epss_spike",
        "vuln_confidence_upgraded",
        "cve_added",
        "repo_branch_changed",
        "repo_finding_added",
        "repo_file_hash_changed",
        "dependency_version_changed",
        "dependency_added",
        "supply_chain_warning_added",
        "secret_fingerprint_added",
        "secret_fingerprint_disappeared",
    } <= chg_types

    disappeared = next(c for c in changes if c.change_type == "secret_fingerprint_disappeared")
    assert "does not prove revocation" in disappeared.new_summary

    # Threat hunting + anomaly separation + alert deduplication & critical escalation bypass
    rules = default_builtin_hunting_rules(now=t1)
    dets = evaluate_hunting_rules(
        tenant_scope="api:alpha",
        asset_id="ast-1",
        execution_id="exe-2",
        hunt_id=None,
        rules=rules,
        snapshot=snap2,
        changes=changes,
        source_refs=refs2,
        detected_at=t1,
    )
    rule_ids = {d.rule_id for d in dets}
    assert {"HUNT-DNS-001", "HUNT-ASN-002", "HUNT-TLS-003", "HUNT-SUB-004", "HUNT-KEV-006", "HUNT-SEC-009", "HUNT-CORR-011"} <= rule_ids

    anoms = detect_explainable_anomalies(
        tenant_scope="api:alpha",
        asset_id="ast-1",
        execution_id="exe-2",
        hunt_id=None,
        curr_snapshot=snap2,
        changes=changes,
        detected_at=t1,
    )
    assert any(a.detection_kind == "anomaly" and "do not automatically establish malicious" in a.explanation for a in anoms)

    # Confirm arbitrary/malicious hunting rule conditions are rejected cleanly
    with pytest.raises(ValueError):
        validate_rule_conditions({"eval_python": "__import__('os').system('calc')"})

    # Alert cooldown suppression vs CRITICAL escalation
    low_det = ThreatDetection(
        detection_id="det-x",
        tenant_scope="api:alpha",
        asset_id="ast-1",
        detection_kind="rule_match",
        rule_id="HUNT-DNS-001",
        title="DNS Shift",
        category="dns_integrity",
        severity="MEDIUM",
        confidence="HIGH",
        explanation="NS record updated",
        recommended_action="Check NS",
        dedup_key="rule:HUNT-DNS-001:ast-1",
        detected_at=t1,
    )
    first_alert, notify1, _ = evaluate_alert_for_detection(
        detection=low_det,
        importance="high",
        alert_threshold="LOW",
        cooldown_minutes=60,
        existing_matching_alert=None,
        now=t1,
    )
    assert first_alert is not None and notify1 is True

    # Identical MEDIUM alert inside cooldown -> suppressed
    _, notify_dup, reason_dup = evaluate_alert_for_detection(
        detection=low_det,
        importance="high",
        alert_threshold="LOW",
        cooldown_minutes=60,
        existing_matching_alert=first_alert,
        now=t1 + timedelta(minutes=5),
    )
    assert notify_dup is False and reason_dup == "deduplicated_in_cooldown"

    # Escalated CRITICAL finding sharing dedup key inside cooldown -> MUST NOT be suppressed!
    crit_det = low_det.model_copy(update={"severity": "CRITICAL", "explanation": "Critical NS hijack"})
    esc_alert, notify_crit, reason_crit = evaluate_alert_for_detection(
        detection=crit_det,
        importance="high",
        alert_threshold="LOW",
        cooldown_minutes=60,
        existing_matching_alert=first_alert,
        now=t1 + timedelta(minutes=6),
    )
    assert esc_alert is not None and notify_crit is True and reason_crit == "escalated" and esc_alert.status == "ESCALATED"


def test_job_persistence_recovery_cancellation_and_retention(tmp_path: Path) -> None:
    """Verify persistent job uniqueness, stale lease recovery, cancellation, scheduler lock, and pruning."""
    rt = build_runtime(_settings(tmp_path / "jobs"))
    assert rt.monitoring_repository is not None
    repo = rt.monitoring_repository
    now = datetime(2026, 12, 18, 4, 0, tzinfo=UTC)

    svc = ContinuousMonitoringService(monitoring_repository=repo, wall_clock=lambda: now)
    asset = asyncio.run(svc.register_asset(raw_target="example.org", api_identity="alpha"))

    job = asyncio.run(
        svc.enqueue_and_run_asset(
            asset_id=asset.asset_id,
            tenant_scope="api:alpha",
            trigger_type="manual",
            execute_now=False,
        )
    )
    assert isinstance(job, MonitoringJob)

    # Duplicate active job for same asset+profile is blocked
    with pytest.raises(DuplicateMonitoringJobError):
        asyncio.run(
            svc.enqueue_and_run_asset(
                asset_id=asset.asset_id,
                tenant_scope="api:alpha",
                trigger_type="manual",
                execute_now=False,
            )
        )

    # Acquire lease and simulate worker crash (expired lease)
    leased = repo.acquire_job_lease(job_id=job.job_id, worker_id="w1", lease_seconds=30, now=now)
    assert leased is not None and leased.status == "RUNNING"

    recovered = repo.recover_stale_jobs(now=now + timedelta(minutes=10))
    assert len(recovered) == 1 and recovered[0].status == "PENDING" and recovered[0].trigger_type == "recovery"

    # Cancellation works only for owning tenant
    assert repo.cancel_job(job.job_id, tenant_scope="api:beta") is None
    cancelled = repo.cancel_job(job.job_id, tenant_scope="api:alpha", now=now)
    assert cancelled is not None and cancelled.status == "CANCELLED"

    # Scheduler persistent lock blocks competing worker within TTL
    assert repo.try_acquire_scheduler_lock(owner_id="proc-1", ttl_seconds=60, now=now) is True
    assert repo.try_acquire_scheduler_lock(owner_id="proc-2", ttl_seconds=60, now=now + timedelta(seconds=10)) is False
    assert repo.try_acquire_scheduler_lock(owner_id="proc-2", ttl_seconds=60, now=now + timedelta(seconds=90)) is True

    # Old job retention pruning removes old terminal records
    pruned = repo.prune_old_records(retention_days=30, now=now + timedelta(days=45))
    assert pruned >= 1


def test_m14_end_to_end_rest_api_telegram_m13_escalation_and_n8n_resilience(tmp_path: Path) -> None:
    """Verify full M14 lifecycle via FastAPI REST, cross-tenant IDOR protection, Telegram commands, M13 escalation, and n8n resilience."""
    now = datetime(2026, 12, 18, 5, 0, tzinfo=UTC)

    # Mock n8n webhook transport that simulates outage (503) to prove webhook failure NEVER breaks monitoring!
    def failing_n8n(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "n8n offline"})

    rt = build_runtime(
        _settings(tmp_path / "m14_e2e"),
        n8n_transport=httpx.MockTransport(failing_n8n),
    )

    # Mock M8, M10 & M12 services so execution exercises real baseline + hunting + M13 escalation cleanly without network!
    async def mock_analyze(target: str, **_kwargs) -> DomainIntelReport:
        return DomainIntelReport(
            scan_id=f"m8-{uuid4().hex[:8]}",
            submitted_target=target,
            normalized_target=target,
            target_type="domain",
            scan_status="completed",
            resolved_ips=["93.184.216.34"],
            dns=DnsIntelligence(
                status=IntelLookupStatus.SUCCESS,
                records=[DnsRecord(record_type="A", name=target, value="93.184.216.34")],
                resolved_ipv4=["93.184.216.34"],
                source="DoH",
                retrieved_at=now,
            ),
            rdap=RdapIntelligence(status=IntelLookupStatus.SUCCESS, domain=target, retrieved_at=now),
            tls=TlsIntelligence(status=IntelLookupStatus.NOT_AUTHORIZED, authorized=False, retrieved_at=now),
            risk_score=20,
            risk_category=RiskCategory.LOW,
            confidence=ConfidenceLevel.HIGH,
            findings=CategorizedFindings(),
            risk_explanation="ok",
            scan_timestamp=now,
        )

    async def mock_vuln(target: str, **_kwargs) -> VulnerabilityAssessmentReport:
        return VulnerabilityAssessmentReport(
            assessment_id=f"m10-{uuid4().hex[:8]}",
            target=target,
            assessment_status="completed",
            findings=[
                VulnerabilityFinding(
                    cve=CveRecord(cve_id="CVE-2024-3400", cvss=CvssMetrics(score=10.0, severity="CRITICAL"), epss=EpssMetrics(epss_score=0.97), kev=KevEntry(listed=True), retrieved_at=now),
                    asset_identifier=target,
                    software=SoftwareObservation(asset_identifier=target, product="pan-os", version="11.0.0", evidence_source="analyst_input"),
                    match_confidence="confirmed_version_match",
                    match_reason="confirmed",
                    priority=PriorityBreakdown(cvss_component=40.0, epss_component=24.0, kev_component=20.0, asset_importance_component=5.0, delta_context_component=0.0, confidence_multiplier=1.0, raw_total=89.0, delta_priority_score=96, delta_priority_level="CRITICAL", explanation="critical kev"),
                )
            ],
            started_at=now,
            completed_at=now,
        )

    rt.domain_intel_service.analyze = mock_analyze  # type: ignore[method-assign]
    rt.vulnerability_service.assess_target = mock_vuln  # type: ignore[method-assign]
    if rt.discovery_service is not None:
        async def mock_disc(target: str, **_kwargs) -> DiscoveryReport:
            return DiscoveryReport(
                discovery_id=f"m9-{uuid4().hex[:8]}",
                submitted_target=target,
                root_domain=target,
                discovery_status="completed",
                started_at=now,
                completed_at=now,
            )
        rt.discovery_service.discover = mock_disc  # type: ignore[method-assign]

    app = create_app(rt.settings, runtime=rt)
    client = TestClient(app)
    alpha_hdr = {"X-API-Key": "alpha-secret-key"}
    beta_hdr = {"X-API-Key": "beta-secret-key"}

    assert client.get("/monitoring/assets").status_code == 401

    # Register asset for alpha + verify SSRF target rejected
    assert client.post("/monitoring/assets", headers=alpha_hdr, json={"target": "127.0.0.1"}).status_code == 400
    reg = client.post(
        "/monitoring/assets",
        headers=alpha_hdr,
        json={"target": "example.org", "importance": "critical", "profile_id": "standard"},
    )
    assert reg.status_code == 200
    asset_id = reg.json()["asset_id"]

    # Tenant isolation: beta cannot read, update, scan, or delete alpha's asset
    assert client.get(f"/monitoring/assets/{asset_id}", headers=beta_hdr).status_code == 404
    assert client.post(f"/monitoring/assets/{asset_id}/scan", headers=beta_hdr).status_code == 404
    assert client.delete(f"/monitoring/assets/{asset_id}", headers=beta_hdr).status_code == 404

    # Execute monitoring scan (n8n returns 503, yet scan completes and triggers CRITICAL KEV alert + M13 case!)
    scan_res = client.post(f"/monitoring/assets/{asset_id}/scan", headers=alpha_hdr)
    assert scan_res.status_code == 200
    scan_body = scan_res.json()
    assert scan_body["execution"]["status"] == "COMPLETED", scan_body["execution"]
    assert len(scan_body["alerts"]) >= 1
    assert scan_body["investigation_id"] is not None
    alert_id = scan_body["alerts"][0]["alert_id"]

    # Baseline, history, alerts, ack/resolve, custom rule & profile, summary
    assert client.get(f"/monitoring/assets/{asset_id}/baseline", headers=alpha_hdr).status_code == 200
    assert client.get(f"/monitoring/assets/{asset_id}/history", headers=alpha_hdr).json()["total"] == 1
    assert client.get(f"/monitoring/alerts/{alert_id}", headers=beta_hdr).status_code == 404
    assert client.post(f"/monitoring/alerts/{alert_id}/acknowledge", headers=alpha_hdr).json()["status"] == "ACKNOWLEDGED"
    assert client.post(f"/monitoring/alerts/{alert_id}/resolve", headers=alpha_hdr).json()["status"] == "RESOLVED"

    summary = client.get("/monitoring/dashboard/summary", headers=alpha_hdr).json()
    assert summary["total_assets"] == 1 and summary["monitoring_health"] == "healthy"

    # Threat hunt run & retrieval
    hunt_res = client.post("/monitoring/hunt", headers=alpha_hdr, json={"target": "example.org"})
    assert hunt_res.status_code == 200
    hunt_id = hunt_res.json()["hunt_id"]
    assert client.get(f"/monitoring/hunt/{hunt_id}", headers=alpha_hdr).status_code == 200
    assert client.get(f"/monitoring/hunt/{hunt_id}", headers=beta_hdr).status_code == 404

    # Reject invalid rule syntax via API
    assert client.post(
        "/monitoring/hunting/rules",
        headers=alpha_hdr,
        json={"name": "Bad Rule", "conditions": {"python_code": "1+1"}, "recommended_action": "none"},
    ).status_code == 400

    # Telegram M14 commands + cross-user isolation
    bot_data = {
        "monitoring_service": rt.monitoring_service,
        "monitoring_repository": rt.monitoring_repository,
        "user_rate_limiter": rt.rate_limiter,
    }

    async def _run_tg(handler, uid: int, args: list[str]) -> str:
        replies: list[str] = []

        class _Prog:
            async def edit_text(self, text: str, **_kw) -> None:
                replies.append(text)

        class _Msg:
            async def reply_text(self, text: str, **_kw):
                replies.append(text)
                return _Prog()

        upd = SimpleNamespace(effective_user=SimpleNamespace(id=uid), effective_message=_Msg())
        ctx = SimpleNamespace(args=args, application=SimpleNamespace(bot_data=bot_data))
        await handler(upd, ctx)
        return "\n".join(replies)

    add_txt = asyncio.run(_run_tg(monitor_add_command, 9001, ["delta-test.org", "basic"]))
    assert "Monitored Asset Registered" in add_txt
    assert "delta-test.org" in asyncio.run(_run_tg(monitor_list_command, 9001, []))

    tg_assets, _ = rt.monitoring_repository.list_assets(tenant_scope="tg:9001")
    tg_aid = tg_assets[0].asset_id

    # Cross-user Telegram isolation (user 9002 cannot view/remove/scan/report 9001's asset)
    assert "No monitored asset" in asyncio.run(_run_tg(monitor_status_command, 9002, [tg_aid]))
    assert "No monitored asset" in asyncio.run(_run_tg(monitor_remove_command, 9002, [tg_aid]))

    assert "Monitoring Execution Complete" in asyncio.run(_run_tg(monitor_scan_command, 9001, [tg_aid]))
    assert "Monitoring History" in asyncio.run(_run_tg(monitor_history_command, 9001, [tg_aid]))
    assert "DELTA M14 Monitoring Report" in asyncio.run(_run_tg(monitor_report_command, 9001, [tg_aid]))
    assert "Monitoring Profiles" in asyncio.run(_run_tg(monitor_profiles_command, 9001, []))

    # Hunt & hunt_status via Telegram
    assert "Threat Hunt Complete" in asyncio.run(_run_tg(hunt_command, 9001, ["delta-test.org"]))
    assert "Recent Threat Hunts" in asyncio.run(_run_tg(hunt_status_command, 9001, []))
    assert "Monitoring Alerts" in asyncio.run(_run_tg(monitor_alerts_command, 9001, []))
    tg_alerts, _ = rt.monitoring_repository.list_alerts(tenant_scope="tg:9001")
    if tg_alerts:
        assert "acknowledged" in asyncio.run(_run_tg(monitor_ack_command, 9001, [tg_alerts[0].alert_id]))


def test_m14_n8n_workflow_json_is_valid_inactive_with_placeholders() -> None:
    """Verify M14 monitoring & scheduler integration inside consolidated master workflow."""
    path = (
        Path(__file__).resolve().parents[1]
        / "n8n"
        / "workflows"
        / "DELTA_MASTER_WORKFLOW.json"
    )
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert (
        data["name"]
        == "DELTA — Master Security, Intelligence, Monitoring & Telegram Platform"
    )
    assert data["active"] is False
    nodes = {n["name"]: n for n in data["nodes"]}
    assert "Monitoring Webhook Trigger" in nodes
    assert "Validate & Normalize Inbound Event" in nodes
    assert "Fetch M14 Asset GET" in nodes
    assert "Escalate Alert to M13 Investigation" in nodes
    assert "Notify DELTA Admin" in nodes
    assert "Classify Error & Quarantine DLQ" in nodes
    assert nodes["Monitoring Webhook Trigger"]["parameters"]["path"] == "delta/monitoring-event"
    assert "REPLACE_AFTER_IMPORT" in raw
    for name in ("Monitoring Webhook Trigger", "Fetch M14 Asset GET"):
        assert name in data["connections"]
