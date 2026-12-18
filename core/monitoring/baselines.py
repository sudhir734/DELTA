from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.dependency_intel.models import DependencyIntelReport
from core.discovery.models import DiscoveryReport
from core.domain_intel.models import DomainIntelReport
from core.monitoring.models import AssetBaseline, AssetObservation, BaselineSnapshot
from core.repo_scanner.models import RepoScanReport
from core.unified_intel.entities import sanitize_payload_dict, sanitize_text_for_secrets
from core.unified_intel.models import GraphSnapshot
from core.vulnerabilities.models import VulnerabilityAssessmentReport


def compute_snapshot_hash(snapshot: BaselineSnapshot) -> str:
    canonical = json.dumps(
        snapshot.model_dump(mode="json"),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_baseline_snapshot(
    *,
    asset_id: str,
    tenant_scope: str,
    execution_id: str | None = None,
    m8_report: DomainIntelReport | None = None,
    m9_report: DiscoveryReport | None = None,
    m10_report: VulnerabilityAssessmentReport | None = None,
    m11_report: RepoScanReport | None = None,
    m12_report: DependencyIntelReport | None = None,
    m13_graph: GraphSnapshot | None = None,
    observed_at: datetime | None = None,
) -> tuple[BaselineSnapshot, dict[str, str], list[AssetObservation]]:
    """Build a normalized, secret-free BaselineSnapshot and traceable AssetObservation records."""
    now = (observed_at or datetime.now(UTC)).astimezone(UTC)
    source_refs: dict[str, str] = {}
    observations: list[AssetObservation] = []
    available: list[str] = []

    dns_records: dict[str, list[str]] = {}
    resolved_ips: list[str] = []
    asns: list[str] = []
    cert_fp: str | None = None
    cert_issuer: str | None = None
    cert_not_after: str | None = None
    cert_sans: list[str] = []

    if m8_report is not None and m8_report.scan_status in {"completed", "partial"}:
        available.append("M8")
        ref = f"m8:{m8_report.scan_id}"
        source_refs["M8"] = ref
        if m8_report.dns is not None:
            for rec in m8_report.dns.records:
                cleaned_val = sanitize_text_for_secrets(rec.value)
                if cleaned_val:
                    bucket = dns_records.setdefault(rec.record_type, [])
                    if cleaned_val not in bucket and len(bucket) < 50:
                        bucket.append(cleaned_val)
            for k in list(dns_records):
                dns_records[k] = sorted(dns_records[k])
            if not dns_records.get("A") and m8_report.dns.resolved_ipv4:
                dns_records["A"] = sorted(set(m8_report.dns.resolved_ipv4))[:50]
            if not dns_records.get("AAAA") and m8_report.dns.resolved_ipv6:
                dns_records["AAAA"] = sorted(set(m8_report.dns.resolved_ipv6))[:50]
        resolved_ips = sorted(set(m8_report.resolved_ips))[:50]
        asns = sorted({str(ip.asn) for ip in m8_report.ip_intelligence if ip.asn})[:30]
        if m8_report.tls is not None and m8_report.tls.fingerprint_sha256:
            cert_fp = m8_report.tls.fingerprint_sha256.lower()
            cert_issuer = (
                sanitize_text_for_secrets(m8_report.tls.issuer)[:200]
                if m8_report.tls.issuer
                else None
            )
            cert_not_after = (
                m8_report.tls.valid_until.isoformat()
                if m8_report.tls.valid_until is not None
                else None
            )
            cert_sans = sorted({s.lower() for s in m8_report.tls.san_names})[:100]

        observations.append(
            AssetObservation(
                observation_id=f"obs-{uuid4().hex[:16]}",
                tenant_scope=tenant_scope,
                asset_id=asset_id,
                execution_id=execution_id,
                source_subsystem="M8",
                source_record_ref=ref,
                observation_type="domain_ip_intel",
                confidence="HIGH" if m8_report.scan_status == "completed" else "MEDIUM",
                payload=sanitize_payload_dict(
                    {
                        "resolved_ips": resolved_ips,
                        "asns": asns,
                        "cert_fp": cert_fp,
                        "risk_category": m8_report.risk_category.value,
                    }
                ),
                observed_at=now,
            )
        )

    subdomains: list[str] = []
    public_urls: list[str] = []
    js_endpoints: list[str] = []
    if m9_report is not None and m9_report.discovery_status in {"completed", "partial"}:
        available.append("M9")
        ref = f"m9:{m9_report.discovery_id}"
        source_refs["M9"] = ref
        subdomains = sorted({s.hostname.lower() for s in m9_report.subdomains})[:500]
        public_urls = sorted({u.value for u in m9_report.public_urls})[:500]
        js_endpoints = sorted({e.value for e in m9_report.javascript_endpoints})[:300]
        observations.append(
            AssetObservation(
                observation_id=f"obs-{uuid4().hex[:16]}",
                tenant_scope=tenant_scope,
                asset_id=asset_id,
                execution_id=execution_id,
                source_subsystem="M9",
                source_record_ref=ref,
                observation_type="surface_discovery",
                confidence="HIGH" if m9_report.discovery_status == "completed" else "MEDIUM",
                payload=sanitize_payload_dict(
                    {
                        "subdomain_count": len(subdomains),
                        "url_count": len(public_urls),
                        "js_endpoint_count": len(js_endpoints),
                    }
                ),
                observed_at=now,
            )
        )

    vulns: dict[str, dict[str, Any]] = {}
    if m10_report is not None and m10_report.assessment_status in {"completed", "partial"}:
        available.append("M10")
        ref = f"m10:{m10_report.assessment_id}"
        source_refs["M10"] = ref
        for vf in m10_report.findings:
            cid = vf.cve.cve_id.upper()
            vulns[cid] = {
                "cvss_score": vf.cve.cvss.score,
                "cvss_severity": vf.cve.cvss.severity,
                "epss_score": vf.cve.epss.epss_score,
                "kev_listed": bool(vf.cve.kev.listed),
                "confidence": vf.match_confidence,
                "product": vf.software.product,
                "version": vf.software.version,
            }
        observations.append(
            AssetObservation(
                observation_id=f"obs-{uuid4().hex[:16]}",
                tenant_scope=tenant_scope,
                asset_id=asset_id,
                execution_id=execution_id,
                source_subsystem="M10",
                source_record_ref=ref,
                observation_type="vulnerability_intel",
                confidence="HIGH" if m10_report.assessment_status == "completed" else "MEDIUM",
                payload=sanitize_payload_dict(
                    {
                        "cve_count": len(vulns),
                        "kev_count": sum(1 for v in vulns.values() if v.get("kev_listed")),
                    }
                ),
                observed_at=now,
            )
        )

    repo_default_branch: str | None = None
    repo_archived: bool | None = None
    repo_visibility: str | None = None
    repo_manifests: list[str] = []
    repo_finding_ids: list[str] = []
    repo_file_hashes: dict[str, str] = {}
    if m11_report is not None and m11_report.scan_status in {"completed", "partial"}:
        available.append("M11")
        ref = f"m11:{m11_report.scan_id}"
        source_refs["M11"] = ref
        if m11_report.metadata is not None:
            repo_default_branch = m11_report.metadata.default_branch
            repo_archived = m11_report.metadata.archived
            repo_visibility = m11_report.metadata.visibility
        repo_manifests = sorted({d.manifest_path for d in m11_report.dependencies if d.manifest_path})[:100]
        repo_finding_ids = sorted(
            {
                f"{f.rule_id}:{f.file_path}:{f.line_number or 0}"
                for f in m11_report.findings
            }
        )[:300]
        for fh in m11_report.file_hashes[:200]:
            if fh.sha256:
                repo_file_hashes[fh.file_path] = fh.sha256
        observations.append(
            AssetObservation(
                observation_id=f"obs-{uuid4().hex[:16]}",
                tenant_scope=tenant_scope,
                asset_id=asset_id,
                execution_id=execution_id,
                source_subsystem="M11",
                source_record_ref=ref,
                observation_type="repository_security",
                confidence="HIGH" if m11_report.scan_status == "completed" else "MEDIUM",
                payload=sanitize_payload_dict(
                    {
                        "default_branch": repo_default_branch,
                        "archived": repo_archived,
                        "finding_count": len(repo_finding_ids),
                        "manifest_count": len(repo_manifests),
                    }
                ),
                observed_at=now,
            )
        )

    dependencies: dict[str, str] = {}
    deprecated_packages: list[str] = []
    supply_chain_finding_ids: list[str] = []
    secret_fingerprints: dict[str, dict[str, str]] = {}
    if m12_report is not None and m12_report.scan_status in {"completed", "partial"}:
        available.append("M12")
        ref = f"m12:{m12_report.scan_id}"
        source_refs["M12"] = ref
        for node in m12_report.nodes[:1000]:
            key = f"{node.ecosystem}:{node.normalized_name}@{node.source_manifest}"
            dependencies[key] = node.resolved_version or node.declared_version or "unresolved"
        for pkg_meta in m12_report.package_metadata[:500]:
            if pkg_meta.deprecated:
                deprecated_packages.append(f"{pkg_meta.ecosystem}:{pkg_meta.normalized_name}")
        deprecated_packages = sorted(set(deprecated_packages))[:200]
        supply_chain_finding_ids = sorted(
            {f"{s.indicator_type}:{s.package_name}" for s in m12_report.supply_chain_findings}
        )[:200]
        for dm in m12_report.vulnerabilities:
            cid = dm.cve_id.upper()
            existing = vulns.get(cid, {})
            vulns[cid] = {
                "cvss_score": existing.get("cvss_score") or dm.cvss_score,
                "cvss_severity": existing.get("cvss_severity") or dm.cvss_severity,
                "epss_score": existing.get("epss_score") or dm.epss_score,
                "kev_listed": bool(existing.get("kev_listed") or dm.kev_listed),
                "confidence": dm.match_confidence,
                "product": dm.package_name,
                "version": dm.resolved_version,
            }
        for sec in m12_report.secrets[:500]:
            # Store cryptographic fingerprint and safe metadata only; NEVER raw secret material.
            secret_fingerprints[sec.hmac_fingerprint] = {
                "secret_type": sec.secret_type,
                "confidence": sec.confidence.value if hasattr(sec.confidence, "value") else str(sec.confidence),
                "file_path": sec.file_path,
                "rule_id": sec.rule_id,
            }
        observations.append(
            AssetObservation(
                observation_id=f"obs-{uuid4().hex[:16]}",
                tenant_scope=tenant_scope,
                asset_id=asset_id,
                execution_id=execution_id,
                source_subsystem="M12",
                source_record_ref=ref,
                observation_type="dependency_and_secret_intel",
                confidence="HIGH" if m12_report.scan_status == "completed" else "MEDIUM",
                payload=sanitize_payload_dict(
                    {
                        "dependency_count": len(dependencies),
                        "deprecated_count": len(deprecated_packages),
                        "secret_fingerprint_count": len(secret_fingerprints),
                        "supply_chain_count": len(supply_chain_finding_ids),
                    }
                ),
                observed_at=now,
            )
        )

    relationship_keys: list[str] = []
    if m13_graph is not None:
        available.append("M13")
        source_refs["M13"] = f"m13:graph:{len(m13_graph.nodes)}n/{len(m13_graph.edges)}e"
        relationship_keys = sorted(
            {
                f"{e.source_entity_id}->{e.relationship_type}->{e.target_entity_id}"
                for e in m13_graph.edges
            }
        )[:300]
        observations.append(
            AssetObservation(
                observation_id=f"obs-{uuid4().hex[:16]}",
                tenant_scope=tenant_scope,
                asset_id=asset_id,
                execution_id=execution_id,
                source_subsystem="M13",
                source_record_ref=source_refs["M13"],
                observation_type="correlation_graph",
                confidence="HIGH",
                payload={"node_count": len(m13_graph.nodes), "edge_count": len(m13_graph.edges)},
                observed_at=now,
            )
        )

    snapshot = BaselineSnapshot(
        dns_records=dns_records,
        resolved_ips=resolved_ips,
        asns=asns,
        certificate_fingerprint=cert_fp,
        certificate_issuer=cert_issuer,
        certificate_not_after=cert_not_after,
        certificate_sans=cert_sans,
        subdomains=subdomains,
        public_urls=public_urls,
        js_endpoints=js_endpoints,
        vulnerabilities=vulns,
        repo_default_branch=repo_default_branch,
        repo_archived=repo_archived,
        repo_visibility=repo_visibility,
        repo_manifests=repo_manifests,
        repo_finding_ids=repo_finding_ids,
        repo_file_hashes=repo_file_hashes,
        dependencies=dependencies,
        deprecated_packages=deprecated_packages,
        supply_chain_finding_ids=supply_chain_finding_ids,
        secret_fingerprints=secret_fingerprints,
        relationship_keys=relationship_keys,
        available_subsystems=sorted(set(available)),
    )
    return snapshot, source_refs, observations


def make_versioned_baseline(
    *,
    asset_id: str,
    tenant_scope: str,
    previous_version: int,
    snapshot: BaselineSnapshot,
    source_refs: dict[str, str],
    created_at: datetime | None = None,
) -> AssetBaseline:
    now = (created_at or datetime.now(UTC)).astimezone(UTC)
    return AssetBaseline(
        baseline_id=f"base-{uuid4().hex[:16]}",
        tenant_scope=tenant_scope,
        asset_id=asset_id,
        version=max(1, previous_version + 1),
        snapshot_hash=compute_snapshot_hash(snapshot),
        snapshot=snapshot,
        source_refs=source_refs,
        is_current=True,
        created_at=now,
    )


def summarize_baseline_diffs_text(changes: Sequence[Any]) -> str:
    if not changes:
        return "No material baseline differences recorded."
    return "; ".join(f"{c.change_type}: {c.new_summary[:80]}" for c in changes[:8])
