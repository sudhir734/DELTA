import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from bot.config import Settings
from bot.investigations import (
    investigate_command,
    investigation_add_command,
    investigation_detail_command,
    investigation_graph_command,
    investigation_report_command,
    investigation_risk_command,
    investigation_timeline_command,
    investigations_list_command,
)
from core.dependency_intel.models import (
    DependencyGraphStats,
    DependencyIntelReport,
    DependencyNode,
    DependencyRiskSummary,
    DependencyScoreBreakdown,
    DependencyVulnerabilityMatch,
    SecretIntelFinding,
    SecretScoreBreakdown,
)
from core.discovery.models import DiscoveryReport, DiscoverySubdomain
from core.domain_intel.models import (
    CategorizedFindings,
    DnsIntelligence,
    DomainIntelReport,
    IntelLookupStatus,
    IpIntelligence,
    RdapIntelligence,
    TlsIntelligence,
)
from core.models import ConfidenceLevel, RiskCategory
from core.repo_scanner.models import (
    RepoDependencyObservation,
    RepoMetadata,
    RepoRiskSummary,
    RepoScanReport,
)
from core.runtime import build_runtime
from core.unified_intel.correlator import build_bounded_graph, correlate_reports
from core.unified_intel.entities import (
    infer_target_entity_type,
    normalize_entity_value,
    resolve_entity,
    sanitize_text_for_secrets,
)
from core.unified_intel.models import EntityRelationship, NormalizedEntity
from core.unified_intel.risk_engine import assess_unified_investigation_risk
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
from database.dependency_repository import DependencyRepository
from database.discovery_repository import DiscoveryRepository
from database.intel_repository import IntelRepository
from database.repo_scanner_repository import RepoScannerRepository
from database.vulnerability_repository import VulnerabilityRepository


def _settings(tmp_path: Path, **overrides) -> Settings:
    base = {
        "telegram_bot_token": None,
        "virustotal_api_key": None,
        "virustotal_timeout_seconds": 10.0,
        "n8n_webhook_url": "https://n8n.example.com/webhook/delta/scan-event",
        "n8n_webhook_secret": "test-webhook-secret",
        "database_path": tmp_path / "delta_m13.sqlite3",
        "delta_api_keys": ("alpha-key-1234567890", "beta-key-0987654321"),
        "max_requests_per_minute": 40,
        "reports_dir": tmp_path / "reports",
    }
    base.update(overrides)
    return Settings(**base)


def test_entity_resolution_normalization_and_no_false_merges() -> None:
    """Verify deterministic normalization across domains, IPv4/IPv6, repos, packages, CVEs, and ambiguous separation."""
    e1 = resolve_entity(entity_type="domain", raw_value="EXAMPLE.COM.", tenant_scope="api:a")
    e2 = resolve_entity(entity_type="domain", raw_value="https://example.com/login", tenant_scope="api:a")
    assert e1.entity_id == e2.entity_id == "domain:example.com"

    ip6_a = resolve_entity(entity_type="ipv6", raw_value="2001:4860:4860:0:0:0:0:8888", tenant_scope="api:a")
    ip6_b = resolve_entity(entity_type="ipv6", raw_value="2001:4860:4860::8888", tenant_scope="api:a")
    assert ip6_a.entity_id == ip6_b.entity_id == "ipv6:2001:4860:4860::8888"

    repo_a = resolve_entity(entity_type="repository", raw_value="https://github.com/Octocat/Hello-World.git", tenant_scope="api:a")
    repo_b = resolve_entity(entity_type="repository", raw_value="octocat/hello-world", tenant_scope="api:a")
    assert repo_a.entity_id == repo_b.entity_id == "repository:octocat/hello-world"

    # Similar names NEVER falsely merged
    pkg_good = resolve_entity(entity_type="software_package", raw_value="requests", ecosystem_hint="python", tenant_scope="api:a")
    pkg_typo = resolve_entity(entity_type="software_package", raw_value="reqeusts", ecosystem_hint="python", tenant_scope="api:a")
    assert pkg_good.entity_id != pkg_typo.entity_id

    cve_ent = resolve_entity(entity_type="cve", raw_value="cve-2021-23337", tenant_scope="api:a")
    assert cve_ent.entity_id == "cve:CVE-2021-23337"

    with pytest.raises(ValueError):
        normalize_entity_value("ipv4", "2001:4860:4860::8888")

    assert infer_target_entity_type("cve-2024-3400")[0] == "cve"
    assert infer_target_entity_type("AS15169")[0] == "asn"
    assert infer_target_entity_type("acme/demo")[0] == "repository"
    assert infer_target_entity_type("8.8.8.8")[0] == "ipv4"
    assert "ghp_" + "A" * 24 not in sanitize_text_for_secrets("token=ghp_" + "A" * 24)


def test_cross_milestone_correlation_and_bounded_graph_traversal() -> None:
    """Verify M8-M12 correlation rules, shared-infrastructure caveat, and bounded BFS cycle protection."""
    now = datetime(2026, 12, 18, 2, 0, tzinfo=UTC)
    m8_rep = DomainIntelReport(
        scan_id="m8-1",
        submitted_target="example.com",
        normalized_target="example.com",
        target_type="domain",
        scan_status="completed",
        resolved_ips=["93.184.216.34"],
        dns=DnsIntelligence(
            status=IntelLookupStatus.SUCCESS,
            resolved_ipv4=["93.184.216.34"],
            source="DoH",
            retrieved_at=now,
        ),
        ip_intelligence=[
            IpIntelligence(
                ip_address="93.184.216.34",
                ip_version=4,
                ip_type="public",
                asn="AS15133",
                as_org="Edgecast Inc.",
                status=IntelLookupStatus.SUCCESS,
                source="RDAP-IP",
                retrieved_at=now,
            )
        ],
        rdap=RdapIntelligence(status=IntelLookupStatus.SUCCESS, domain="example.com", retrieved_at=now),
        tls=TlsIntelligence(
            status=IntelLookupStatus.SUCCESS,
            authorized=True,
            fingerprint_sha256="a" * 64,
            san_names=["example.com", "cdn.example.com"],
            retrieved_at=now,
        ),
        risk_score=15,
        risk_category=RiskCategory.LOW,
        confidence=ConfidenceLevel.HIGH,
        findings=CategorizedFindings(),
        risk_explanation="Low infra score",
        scan_timestamp=now,
    )
    m9_rep = DiscoveryReport(
        discovery_id="m9-1",
        submitted_target="example.com",
        root_domain="example.com",
        discovery_status="completed",
        subdomains=[
            DiscoverySubdomain(
                hostname="api.example.com",
                root_domain="example.com",
                sources=["crt.sh"],
                resolved_ipv4=["93.184.216.34"],
            )
        ],
        started_at=now,
        completed_at=now,
    )
    m10_rep = VulnerabilityAssessmentReport(
        assessment_id="m10-1",
        target="example.com",
        assessment_status="completed",
        software_observations=[
            SoftwareObservation(
                asset_identifier="example.com",
                product="nginx",
                version=None,
                evidence_source="passive_tech",
            )
        ],
        findings=[
            VulnerabilityFinding(
                cve=CveRecord(
                    cve_id="CVE-2023-44487",
                    cvss=CvssMetrics(score=7.5, severity="HIGH"),
                    epss=EpssMetrics(epss_score=0.91),
                    kev=KevEntry(listed=True),
                    retrieved_at=now,
                ),
                asset_identifier="example.com",
                software=SoftwareObservation(
                    asset_identifier="example.com", product="nginx", evidence_source="passive_tech"
                ),
                match_confidence="possible_technology_match",
                match_reason="Technology indicator without version",
                priority=PriorityBreakdown(
                    cvss_component=30.0,
                    epss_component=22.75,
                    kev_component=20.0,
                    asset_importance_component=5.0,
                    delta_context_component=0.0,
                    confidence_multiplier=0.45,
                    raw_total=77.75,
                    delta_priority_score=35,
                    delta_priority_level="LOW",
                    explanation="Possible match only",
                ),
            )
        ],
        started_at=now,
        completed_at=now,
    )
    m11_rep = RepoScanReport(
        scan_id="m11-1",
        submitted_target="acme/portal",
        owner="acme",
        repo_name="portal",
        full_name="acme/portal",
        canonical_url="https://github.com/acme/portal",
        scan_status="completed",
        metadata=RepoMetadata(
            full_name="acme/portal", owner="acme", name="portal", retrieved_at=now
        ),
        risk_summary=RepoRiskSummary(
            risk_score=55,
            risk_category=RiskCategory.MEDIUM,
            confidence=ConfidenceLevel.HIGH,
            explanation="Medium repository findings",
        ),
        dependencies=[RepoDependencyObservation(manifest_path="package.json", ecosystem="npm", package_name="lodash")],
        started_at=now,
        completed_at=now,
    )
    m12_rep = DependencyIntelReport(
        scan_id="m12-1",
        submitted_target="acme/portal",
        owner="acme",
        repo_name="portal",
        full_name="acme/portal",
        canonical_url="https://github.com/acme/portal",
        scan_status="completed",
        graph_stats=DependencyGraphStats(direct_count=1, total_nodes=1),
        nodes=[
            DependencyNode(
                node_id="npm:lodash:4.17.20:package-lock.json",
                ecosystem="npm",
                package_name="lodash",
                normalized_name="lodash",
                declared_version="4.17.20",
                resolved_version="4.17.20",
                classification="direct",
                scope="production",
                source_manifest="package-lock.json",
                evidence="locked",
            )
        ],
        vulnerabilities=[
            DependencyVulnerabilityMatch(
                node_id="npm:lodash:4.17.20:package-lock.json",
                ecosystem="npm",
                package_name="lodash",
                resolved_version="4.17.20",
                classification="direct",
                cve_id="CVE-2021-23337",
                verdict="confirmed_version_match",
                match_confidence="confirmed_version_match",
                cvss_score=7.2,
                cvss_severity="HIGH",
                epss_score=0.75,
                kev_listed=True,
                delta_priority_score=78,
                delta_priority_level="HIGH",
                match_reason="Confirmed range",
                remediation="Upgrade lodash",
            )
        ],
        secrets=[
            SecretIntelFinding(
                secret_type="github_token",
                provider="GitHub",
                file_path=".env",
                line_number=2,
                rule_id="M12-SEC-GITHUB-PAT",
                severity="CRITICAL",
                confidence=ConfidenceLevel.HIGH,
                masked_evidence="ghp_****WXYZ",
                hmac_fingerprint="abcd1234abcd1234",
                exposure_context="env_or_config_file",
                first_seen_at=now,
                local_validation="local_provider_prefix_valid",
                remediation="Rotate token",
            )
        ],
        risk_summary=DependencyRiskSummary(
            overall_risk_score=78,
            overall_risk_category=RiskCategory.HIGH,
            confidence=ConfidenceLevel.HIGH,
            dependency_breakdown=DependencyScoreBreakdown(score=75, category=RiskCategory.HIGH),
            secret_breakdown=SecretScoreBreakdown(score=71, category=RiskCategory.HIGH),
        ),
        started_at=now,
        completed_at=now,
    )

    bundle = correlate_reports(
        investigation_id="inv-1",
        tenant_scope="api:alpha",
        now=now,
        m8_reports=[m8_rep],
        m9_reports=[m9_rep],
        m10_reports=[m10_rep],
        m11_reports=[m11_rep],
        m12_reports=[m12_rep],
    )
    rel_types = {r.relationship_type for r in bundle.relationships}
    assert {"RESOLVES_TO", "HOSTED_ON", "HAS_CERTIFICATE", "CERTIFICATE_REFERENCES", "HAS_SUBDOMAIN", "AFFECTED_BY_CVE", "DEPENDS_ON", "CONTAINS_SECRET"} <= rel_types
    # Possible M10 match must never be promoted to CONFIRMED
    cve_nginx_rel = next(r for r in bundle.relationships if r.target_entity_id == "cve:CVE-2023-44487")
    assert cve_nginx_rel.confidence == "LOW" and cve_nginx_rel.observation_kind == "inferred"

    # Bounded graph traversal with cycle detection & depth/node limits
    cyc_nodes = [
        NormalizedEntity(
            entity_id=f"domain:n{i}.example",
            entity_type="domain",
            display_value=f"n{i}.example",
            normalized_value=f"n{i}.example",
            first_seen_at=now,
            last_seen_at=now,
            tenant_scope="api:alpha",
        )
        for i in range(4)
    ]
    cyc_rels = [
        EntityRelationship(
            relationship_id=f"rel-{i}",
            source_entity_id=f"domain:n{i}.example",
            target_entity_id=f"domain:n{(i + 1) % 4}.example",
            relationship_type="SHARES_INFRASTRUCTURE",
            observation_kind="inferred",
            evidence_ref="test",
            source_subsystem="M13",
            confidence="LOW",
            first_observed_at=now,
            last_observed_at=now,
            explanation="Cycle test",
        )
        for i in range(4)
    ]
    snap = build_bounded_graph(
        seed_entity_ids=["domain:n0.example"],
        all_entities=cyc_nodes,
        all_relationships=cyc_rels,
        max_depth=2,
        max_nodes=3,
        max_edges=10,
    )
    assert snap.truncated is True
    assert len(snap.nodes) <= 3

    # Unified risk separates official CVSS from weighted DELTA dimensions cleanly and does not inflate on empty data
    empty_risk = assess_unified_investigation_risk(investigation_id="inv-empty", assessment_id="ra-0")
    assert empty_risk.overall_risk_score is None and empty_risk.overall_risk_category == RiskCategory.UNKNOWN

    full_risk = assess_unified_investigation_risk(
        investigation_id="inv-1",
        assessment_id="ra-1",
        m8_reports=[m8_rep],
        m10_reports=[m10_rep],
        m11_reports=[m11_rep],
        m12_reports=[m12_rep],
    )
    assert full_risk.overall_risk_score is not None and full_risk.kev_match_count == 2
    assert full_risk.official_cvss_max == 7.5


def test_m13_rest_api_telegram_isolation_and_n8n_workflow(tmp_path: Path) -> None:
    """Verify full M13 investigation API CRUD, tenant isolation, evidence secret scrubbing, Telegram commands, and n8n JSON."""
    now = datetime(2026, 12, 18, 2, 10, tzinfo=UTC)
    n8n_events: list[dict] = []

    def n8n_handler(request: httpx.Request) -> httpx.Response:
        n8n_events.append(json.loads(request.content.decode()))
        return httpx.Response(200, json={"ok": True})

    rt = build_runtime(
        _settings(tmp_path / "m13_api"),
        n8n_transport=httpx.MockTransport(n8n_handler),
    )

    # Seed an existing M8 & M12 persisted scan owned by api:alpha & telegram user 7001
    m8_rep = DomainIntelReport(
        scan_id=str(uuid4()),
        submitted_target="example.org",
        normalized_target="example.org",
        target_type="domain",
        scan_status="completed",
        resolved_ips=["93.184.216.34"],
        dns=DnsIntelligence(status=IntelLookupStatus.SUCCESS, resolved_ipv4=["93.184.216.34"], source="DoH", retrieved_at=now),
        ip_intelligence=[],
        rdap=RdapIntelligence(status=IntelLookupStatus.SUCCESS, domain="example.org", retrieved_at=now),
        tls=TlsIntelligence(status=IntelLookupStatus.NOT_AUTHORIZED, authorized=False, retrieved_at=now),
        risk_score=10,
        risk_category=RiskCategory.LOW,
        confidence=ConfidenceLevel.HIGH,
        findings=CategorizedFindings(),
        risk_explanation="Baseline check",
        scan_timestamp=now,
    )
    with rt.database.connection() as conn, conn:
        conn.execute(
            "INSERT INTO scans (id, telegram_user_id, api_identity, target, target_type, risk_score, risk_category, confidence, provider_results, scan_status, created_at) VALUES (?, NULL, 'alpha', 'example.org', 'DOMAIN', 10, 'LOW', 'HIGH', '[]', 'completed', ?)",
            (m8_rep.scan_id, now.isoformat()),
        )
    IntelRepository(rt.database).save_intel_report(
        scan_id=m8_rep.scan_id,
        normalized_target="example.org",
        payload=m8_rep.model_dump(mode="json"),
        created_at=now,
    )

    # Also validate that legacy helper repos still initialize cleanly without interference
    assert DiscoveryRepository(rt.database) is not None
    assert VulnerabilityRepository(rt.database) is not None
    assert RepoScannerRepository(rt.database) is not None
    assert DependencyRepository(rt.database) is not None

    # Resolve real api_identity for alpha key so M8 connector finds it cleanly
    app = create_app(runtime=rt)
    alpha_id = app.state.authenticator.authenticate("alpha-key-1234567890").identity_id
    with rt.database.connection() as conn, conn:
        conn.execute("UPDATE scans SET api_identity = ? WHERE id = ?", (alpha_id, m8_rep.scan_id))

    client = TestClient(app)
    alpha = {"X-API-Key": "alpha-key-1234567890"}
    beta = {"X-API-Key": "beta-key-0987654321"}

    assert client.post("/investigations", json={"title": "Unauth"}).status_code == 401

    create_res = client.post(
        "/investigations",
        headers=alpha,
        json={"title": "Alpha Investigation", "priority": "HIGH", "initial_targets": ["example.org"]},
    )
    assert create_res.status_code == 200
    body = create_res.json()
    inv_id = body["investigation"]["investigation_id"]
    assert any(e["entity_id"] == "ipv4:93.184.216.34" for e in body["entities"])

    # Tenant B cannot see or mutate Tenant A's investigation
    assert client.get(f"/investigations/{inv_id}", headers=beta).status_code == 404
    assert client.patch(f"/investigations/{inv_id}", headers=beta, json={"status": "CLOSED"}).status_code == 404

    assert client.get("/investigations", headers=alpha).json()["total"] == 1
    assert client.patch(f"/investigations/{inv_id}", headers=alpha, json={"status": "IN_PROGRESS"}).json()["status"] == "IN_PROGRESS"

    # Manual evidence and analyst notes scrub accidental raw secret strings
    fake_secret = "ghp_Z8X7C6V5B4N3M2L1K0J9H8G7F6D5"
    ev_res = client.post(
        f"/investigations/{inv_id}/evidence",
        headers=alpha,
        json={"summary": f"Observed token {fake_secret}", "payload": {"raw": fake_secret}},
    )
    assert ev_res.status_code == 200
    assert fake_secret not in json.dumps(ev_res.json())

    note_res = client.post(
        f"/investigations/{inv_id}/notes",
        headers=alpha,
        json={"content": f"Verified host resolution (leaked={fake_secret})"},
    )
    assert note_res.status_code == 200 and fake_secret not in note_res.json()["content"]

    assert len(client.get(f"/investigations/{inv_id}/entities", headers=alpha).json()["items"]) >= 2
    assert len(client.get(f"/investigations/{inv_id}/graph", headers=alpha).json()["edges"]) >= 1
    assert len(client.get(f"/investigations/{inv_id}/timeline", headers=alpha).json()["items"]) >= 2
    assert client.get(f"/investigations/{inv_id}/risk", headers=alpha).status_code == 200

    csv_dl = client.get(f"/investigations/{inv_id}/report?format=csv", headers=alpha)
    assert csv_dl.status_code == 200 and fake_secret not in csv_dl.text
    json_dl = client.get(f"/investigations/{inv_id}/report?format=json", headers=alpha)
    assert json_dl.status_code == 200

    # Global entity & graph endpoints + /intelligence/correlate
    assert client.get("/intelligence/entities/domain/example.org", headers=alpha).status_code == 200
    assert client.get("/intelligence/entities/domain/example.org", headers=beta).status_code == 404
    assert client.get("/intelligence/graph/domain/example.org", headers=alpha).status_code == 200

    corr_res = client.post("/intelligence/correlate", headers=alpha, json={"target": "example.org"})
    assert corr_res.status_code == 200

    # Telegram commands + cross-user ownership checks
    bot_data = {
        "unified_investigation_service": rt.unified_investigation_service,
        "investigation_repository": rt.investigation_repository,
        "user_rate_limiter": rt.rate_limiter,
    }
    tg_replies: list[str] = []
    prog = SimpleNamespace(edit_text=AsyncMock(side_effect=lambda t, **kw: tg_replies.append(t)))
    msg1 = SimpleNamespace(reply_text=AsyncMock(side_effect=lambda t, **kw: prog if "Correlating" in t else tg_replies.append(t)))
    upd1 = SimpleNamespace(effective_user=SimpleNamespace(id=7001), effective_message=msg1)
    asyncio.run(investigate_command(upd1, SimpleNamespace(args=["example.org"], application=SimpleNamespace(bot_data=bot_data))))
    assert any("DELTA Unified Investigation" in r for r in tg_replies)

    with rt.database.connection() as conn:
        tg_inv = conn.execute("SELECT id FROM investigations WHERE telegram_user_id = 7001 ORDER BY created_at DESC LIMIT 1").fetchone()
    assert tg_inv is not None
    tg_inv_id = str(tg_inv["id"])

    asyncio.run(investigations_list_command(upd1, SimpleNamespace(args=[], application=SimpleNamespace(bot_data=bot_data))))
    asyncio.run(investigation_detail_command(upd1, SimpleNamespace(args=[tg_inv_id], application=SimpleNamespace(bot_data=bot_data))))
    asyncio.run(investigation_add_command(upd1, SimpleNamespace(args=[tg_inv_id, "8.8.8.8"], application=SimpleNamespace(bot_data=bot_data))))
    asyncio.run(investigation_report_command(upd1, SimpleNamespace(args=[tg_inv_id], application=SimpleNamespace(bot_data=bot_data))))
    asyncio.run(investigation_graph_command(upd1, SimpleNamespace(args=[tg_inv_id], application=SimpleNamespace(bot_data=bot_data))))
    asyncio.run(investigation_timeline_command(upd1, SimpleNamespace(args=[tg_inv_id], application=SimpleNamespace(bot_data=bot_data))))
    asyncio.run(investigation_risk_command(upd1, SimpleNamespace(args=[tg_inv_id], application=SimpleNamespace(bot_data=bot_data))))
    assert any("Investigation Graph" in r for r in tg_replies)
    assert any("Unified Risk Assessment" in r for r in tg_replies)

    # Another Telegram user cannot access 7001's investigation
    u2_replies: list[str] = []
    upd2 = SimpleNamespace(
        effective_user=SimpleNamespace(id=8888),
        effective_message=SimpleNamespace(reply_text=AsyncMock(side_effect=lambda t, **kw: u2_replies.append(t))),
    )
    asyncio.run(investigation_detail_command(upd2, SimpleNamespace(args=[tg_inv_id], application=SimpleNamespace(bot_data=bot_data))))
    assert any("no investigation" in r.lower() for r in u2_replies)

    # Archive + Delete
    assert client.delete(f"/investigations/{inv_id}?archive_only=true", headers=alpha).json()["archived"] is True
    assert client.delete(f"/investigations/{inv_id}", headers=alpha).json()["deleted"] is True
    assert any(e.get("event_type") == "investigation_updated" for e in n8n_events)


def test_m13_n8n_workflow_json_is_valid_inactive_with_placeholders() -> None:
    wf_path = Path(r"C:\DELTA\n8n\workflows\DELTA_MASTER_WORKFLOW.json")
    data = json.loads(wf_path.read_text(encoding="utf-8"))
    assert data["active"] is False
    assert (
        data["name"]
        == "DELTA — Master Security, Intelligence, Monitoring & Telegram Platform"
    )
    assert len(data["nodes"]) >= 50
    webhook = next(
        n
        for n in data["nodes"]
        if n["type"] == "n8n-nodes-base.webhook"
        and n["parameters"].get("path") == "delta/investigation-event"
    )
    assert webhook["parameters"]["authentication"] == "headerAuth"
    for node in data["nodes"]:
        for cred in node.get("credentials", {}).values():
            assert cred["id"] == "REPLACE_AFTER_IMPORT"
