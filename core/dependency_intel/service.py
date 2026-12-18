from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from html import escape as html_escape
from typing import Any
from uuid import uuid4

from core.dependency_intel.models import (
    DependencyIntelReport,
    DependencyNode,
    DependencyRiskSummary,
    DependencyVulnerabilityMatch,
    PackageMetadataResult,
    ProviderStatusEntry,
    SecretIntelFinding,
    SupplyChainFinding,
)
from core.dependency_intel.parsers import (
    build_dependency_graph,
    is_dependency_manifest_or_lockfile,
    is_lockfile_path,
)
from core.dependency_intel.registry_client import PackageRegistryClient
from core.dependency_intel.scoring import compute_unified_risk_summary
from core.dependency_intel.secret_intel import analyze_secret_intelligence
from core.dependency_intel.supply_chain import analyze_supply_chain_risks
from core.models import DependencyIntelEvent
from core.repo_scanner.github_client import (
    GitHubRepoClient,
    select_eligible_repo_files,
)
from core.repo_scanner.models import RepoIdentifier, parse_github_repo_target
from core.vulnerabilities.matcher import normalize_product_name
from core.vulnerabilities.models import AssetImportance, SoftwareObservation
from core.vulnerabilities.service import VulnerabilityService
from database.connection import DatabaseError
from database.dependency_repository import DependencyRepository
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)


def _short_product(node: DependencyNode) -> str:
    return node.package_name.split(":")[-1].split("/")[-1].strip()


class DependencyIntelService:
    """Orchestrates M12 dependency graph analysis, registry enrichment, M10 CVE matching, secret intel, and supply-chain analysis."""

    def __init__(
        self,
        *,
        github_client: GitHubRepoClient,
        registry_client: PackageRegistryClient,
        vulnerability_service: VulnerabilityService,
        dependency_repository: DependencyRepository | None = None,
        n8n_client: N8nClient | None = None,
        secret_hmac_key: bytes = b"delta-default-hmac-key",
        enabled: bool = True,
        max_graph_depth: int = 20,
        max_nodes: int = 10000,
        max_manifests: int = 40,
        max_files: int = 40,
        max_file_bytes: int = 262144,
        max_total_bytes: int = 4194304,
        max_repo_size_kb: int = 102400,
        max_registry_requests: int = 25,
        max_cve_products: int = 20,
        max_concurrency: int = 4,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._github = github_client
        self._registry = registry_client
        self._vuln_service = vulnerability_service
        self._repo = dependency_repository
        self._n8n = n8n_client
        self._hmac_key = secret_hmac_key
        self._enabled = enabled
        self._max_graph_depth = max(1, min(max_graph_depth, 50))
        self._max_nodes = max(10, min(max_nodes, 20000))
        self._max_manifests = max(1, min(max_manifests, 100))
        self._max_files = max(1, min(max_files, 100))
        self._max_file_bytes = max(1024, max_file_bytes)
        self._max_total_bytes = max(4096, max_total_bytes)
        self._max_repo_size_kb = max(100, max_repo_size_kb)
        self._max_registry_requests = max(0, max_registry_requests)
        self._max_cve_products = max(1, min(max_cve_products, 50))
        self._max_concurrency = max(1, min(max_concurrency, 10))
        self._wall_clock = wall_clock

    async def scan_repository(
        self,
        raw_target: str,
        *,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
        include_registry: bool = True,
        include_vulnerabilities: bool = True,
    ) -> DependencyIntelReport:
        started_at = self._wall_clock()
        scan_id = str(uuid4())
        repo_id: RepoIdentifier = parse_github_repo_target(raw_target)

        if not self._enabled:
            completed = self._wall_clock()
            report = self._failed_report(
                scan_id=scan_id,
                raw_target=raw_target,
                repo=repo_id,
                statuses=[
                    ProviderStatusEntry(
                        provider_name="dependency_intel",
                        status="DISABLED",
                        error_message="M12 Dependency Intelligence module is disabled.",
                        retrieved_at=completed,
                    )
                ],
                recommendation="Enable DEPS_INTEL_ENABLED=true in configuration.",
                started_at=started_at,
                completed_at=completed,
            )
            await self._persist_and_notify(
                report, telegram_user_id=telegram_user_id, api_identity=api_identity
            )
            return report

        statuses: list[ProviderStatusEntry] = []
        metadata, meta_status = await self._github.get_metadata(repo_id)
        statuses.append(
            ProviderStatusEntry(
                provider_name=meta_status.provider_name,
                status=meta_status.status,
                error_message=meta_status.error_message,
                retrieved_at=meta_status.retrieved_at,
            )
        )
        if metadata is None:
            completed = self._wall_clock()
            report = self._failed_report(
                scan_id=scan_id,
                raw_target=raw_target,
                repo=repo_id,
                statuses=statuses,
                recommendation=meta_status.error_message
                or "Unable to fetch repository metadata from GitHub.",
                started_at=started_at,
                completed_at=completed,
            )
            await self._persist_and_notify(
                report, telegram_user_id=telegram_user_id, api_identity=api_identity
            )
            return report

        if metadata.size_kb is not None and metadata.size_kb > self._max_repo_size_kb:
            completed = self._wall_clock()
            report = self._failed_report(
                scan_id=scan_id,
                raw_target=raw_target,
                repo=repo_id,
                statuses=statuses,
                recommendation=f"Repository size ({metadata.size_kb} KB) exceeds configured limit ({self._max_repo_size_kb} KB).",
                started_at=started_at,
                completed_at=completed,
            )
            await self._persist_and_notify(
                report, telegram_user_id=telegram_user_id, api_identity=api_identity
            )
            return report

        ref = repo_id.submitted_ref or metadata.default_branch
        blobs, truncated, tree_status = await self._github.get_tree_entries(repo_id, ref)
        statuses.append(
            ProviderStatusEntry(
                provider_name=tree_status.provider_name,
                status=tree_status.status,
                error_message=tree_status.error_message,
                retrieved_at=tree_status.retrieved_at,
            )
        )
        if tree_status.status != "SUCCESS":
            completed = self._wall_clock()
            report = DependencyIntelReport(
                scan_id=scan_id,
                submitted_target=raw_target.strip(),
                owner=repo_id.owner,
                repo_name=repo_id.repo,
                full_name=repo_id.full_name,
                canonical_url=repo_id.canonical_url,
                scan_status="partial",
                risk_summary=DependencyRiskSummary(
                    coverage_notes=["Repository tree enumeration failed."]
                ),
                provider_statuses=statuses,
                recommendations=[
                    tree_status.error_message
                    or "Repository file tree could not be retrieved."
                ],
                started_at=started_at,
                completed_at=completed,
            )
            await self._persist_and_notify(
                report, telegram_user_id=telegram_user_id, api_identity=api_identity
            )
            return report

        # Select all manifests/lockfiles first, plus high-value source files for secrets
        manifest_blobs = [
            b
            for b in blobs
            if is_dependency_manifest_or_lockfile(str(b["path"]))
            and int(b.get("size", 0)) <= self._max_file_bytes
        ]
        # Lockfiles prioritized ahead of direct manifests if manifest count exceeds cap
        manifest_blobs.sort(
            key=lambda b: (0 if is_lockfile_path(str(b["path"])) else 1, str(b["path"]))
        )
        manifest_capped = len(manifest_blobs) > self._max_manifests
        manifest_blobs = manifest_blobs[: self._max_manifests]

        selected_source, _skipped = select_eligible_repo_files(
            blobs,
            max_files=self._max_files,
            max_file_bytes=self._max_file_bytes,
            max_total_bytes=self._max_total_bytes,
        )
        to_fetch_by_path: dict[str, dict[str, Any]] = {}
        for b in manifest_blobs + selected_source:
            to_fetch_by_path.setdefault(str(b["path"]), b)

        sem = asyncio.Semaphore(self._max_concurrency)

        async def _fetch_text(blob: dict[str, Any]) -> tuple[str, str | None, str | None]:
            path = str(blob["path"])
            # Lockfiles can be larger than ordinary source files, permit up to 4x file cap safely bounded by 1 MB
            fetch_limit = min(1048576, self._max_file_bytes * (4 if is_lockfile_path(path) else 1))
            async with sem:
                raw_bytes, err_msg = await self._github.get_file_bytes(
                    repo_id, path, ref, max_bytes=fetch_limit
                )
            if raw_bytes is None:
                return path, None, err_msg
            return path, raw_bytes.decode("utf-8", errors="replace"), None

        fetched = await asyncio.gather(
            *[_fetch_text(b) for b in to_fetch_by_path.values()],
            return_exceptions=False,
        )

        manifest_files: list[tuple[str, str]] = []
        text_files: list[tuple[str, str]] = []
        fetch_failures: list[str] = []
        for path, text, err_msg in fetched:
            if text is None:
                if err_msg and "binary" not in err_msg.lower():
                    fetch_failures.append(f"{path}: {err_msg}")
                continue
            text_files.append((path, text))
            if is_dependency_manifest_or_lockfile(path):
                manifest_files.append((path, text))

        nodes, edges, graph_stats, lifecycle_scripts = build_dependency_graph(
            manifest_files,
            max_depth=self._max_graph_depth,
            max_nodes=self._max_nodes,
        )
        if manifest_capped:
            graph_stats.incomplete_coverage = True
            graph_stats.coverage_notes.append(
                f"Manifest count capped at {self._max_manifests}; additional manifests omitted."
            )

        # Optional registry enrichment (prioritize direct dependencies, bounded by max_registry_requests)
        pkg_metadata: list[PackageMetadataResult] = []
        registry_error_count = 0
        if include_registry and self._max_registry_requests > 0 and nodes:
            unique_pkg_keys: list[tuple[Any, str]] = []
            seen_pkg_keys: set[tuple[Any, str]] = set()
            ordered_nodes = sorted(
                nodes,
                key=lambda n: (0 if n.classification == "direct" else 1, n.depth, n.normalized_name),
            )
            for n in ordered_nodes:
                k = (n.ecosystem, n.package_name)
                norm_k = (n.ecosystem, n.normalized_name)
                if norm_k not in seen_pkg_keys:
                    seen_pkg_keys.add(norm_k)
                    unique_pkg_keys.append(k)
                    if len(unique_pkg_keys) >= self._max_registry_requests:
                        break

            reg_tasks = [
                self._registry.lookup_package(eco, pkg_name)
                for eco, pkg_name in unique_pkg_keys
            ]
            pkg_metadata = list(await asyncio.gather(*reg_tasks, return_exceptions=False))
            for item in pkg_metadata:
                if item.status in {"ERROR", "TIMEOUT", "RATE_LIMITED", "BLOCKED_SSRF"}:
                    registry_error_count += 1
                    statuses.append(
                        ProviderStatusEntry(
                            provider_name=f"{item.source_registry}:{item.normalized_name}",
                            status=item.status,
                            error_message=item.error_message,
                            retrieved_at=item.retrieved_at,
                        )
                    )

        # Automated M10 CVE correlation (never claims product-only matches as confirmed vulnerable)
        vulnerabilities: list[DependencyVulnerabilityMatch] = []
        not_affected_checks: list[dict[str, Any]] = []
        vuln_provider_failures = False

        if include_vulnerabilities and nodes:
            observations: list[SoftwareObservation] = []
            node_by_id: dict[str, DependencyNode] = {}
            ordered_for_cve = sorted(
                nodes,
                key=lambda n: (
                    0 if n.classification == "direct" else 1,
                    0 if n.resolved_version else 1,
                    n.normalized_name,
                ),
            )
            for n in ordered_for_cve:
                node_by_id[n.node_id] = n
                imp: AssetImportance = (
                    "high"
                    if (n.classification == "direct" and n.scope == "production")
                    else "medium"
                )
                observations.append(
                    SoftwareObservation(
                        asset_identifier=n.node_id,
                        vendor=None,
                        product=_short_product(n),
                        version=n.resolved_version,
                        evidence_source=f"m12_{n.ecosystem}",
                        evidence_detail=f"{n.source_manifest}: {n.package_name} {n.resolved_version or 'unpinned'}",
                        asset_importance=imp,
                    )
                )

            m10_findings, vuln_statuses, nvd_by_product = (
                await self._vuln_service.correlate_software_observations(
                    observations,
                    max_products=self._max_cve_products,
                )
            )
            for st in vuln_statuses:
                statuses.append(
                    ProviderStatusEntry(
                        provider_name=st.provider_name,
                        status=st.status.upper(),
                        error_message=st.error_message,
                        retrieved_at=st.retrieved_at,
                    )
                )
                if st.status in {"error", "timeout", "rate_limited", "unavailable"}:
                    vuln_provider_failures = True

            matched_pairs: set[tuple[str, str]] = set()
            for vf in m10_findings:
                nid = vf.software.asset_identifier
                node_obj = node_by_id.get(nid)
                if node_obj is None:
                    continue
                if vf.cve.cve_id not in node_obj.associated_cves:
                    node_obj.associated_cves.append(vf.cve.cve_id)
                matched_pairs.add((nid, vf.cve.cve_id))
                vulnerabilities.append(
                    DependencyVulnerabilityMatch(
                        node_id=nid,
                        ecosystem=node_obj.ecosystem,
                        package_name=node_obj.package_name,
                        resolved_version=node_obj.resolved_version,
                        classification=node_obj.classification,
                        cve_id=vf.cve.cve_id,
                        verdict=vf.match_confidence,
                        match_confidence=vf.match_confidence,
                        cvss_version=vf.cve.cvss.version,
                        cvss_score=vf.cve.cvss.score,
                        cvss_severity=vf.cve.cvss.severity,
                        epss_score=vf.cve.epss.epss_score,
                        epss_percentile=vf.cve.epss.percentile,
                        kev_listed=vf.cve.kev.listed,
                        kev_date_added=vf.cve.kev.date_added,
                        kev_due_date=vf.cve.kev.due_date,
                        delta_priority_score=vf.priority.delta_priority_score,
                        delta_priority_level=vf.priority.delta_priority_level,
                        match_reason=vf.match_reason,
                        remediation=vf.cve.remediation
                        or f"Upgrade {node_obj.package_name} to a non-affected version.",
                        references=vf.cve.references[:5],
                    )
                )

            # Explicitly distinguish verified `not_affected` for resolved versions vs `insufficient_evidence`
            for n in ordered_for_cve:
                if not n.resolved_version:
                    continue
                _, norm_prod = normalize_product_name(_short_product(n))
                cands = nvd_by_product.get(norm_prod, [])
                if not cands:
                    continue
                if not any(m_nid == n.node_id for m_nid, _ in matched_pairs):
                    not_affected_checks.append(
                        {
                            "node_id": n.node_id,
                            "package_name": n.package_name,
                            "ecosystem": n.ecosystem,
                            "resolved_version": n.resolved_version,
                            "verdict": "not_affected",
                            "cves_evaluated": len(cands),
                        }
                    )

        # Advanced Secret Intelligence with tenant-scoped HMAC duplicate lookup
        prior_fps: dict[str, datetime] = {}
        # Run a first pass cleanly only once we know prior_fps? Better: extract secrets first, query repo for prior fingerprints if repo present!
        now_ts = self._wall_clock()
        preliminary_secrets = analyze_secret_intelligence(
            text_files, hmac_key=self._hmac_key, detected_at=now_ts
        )
        if (
            self._repo is not None
            and preliminary_secrets
            and (telegram_user_id is not None or api_identity is not None)
        ):
            try:
                prior_fps = self._repo.lookup_prior_secret_fingerprints(
                    telegram_user_id=telegram_user_id,
                    api_identity=api_identity,
                    hmac_fingerprints=[s.hmac_fingerprint for s in preliminary_secrets],
                )
            except DatabaseError as exc:
                logger.warning("Prior secret fingerprint lookup skipped (%s).", type(exc).__name__)
        secrets: list[SecretIntelFinding] = (
            analyze_secret_intelligence(
                text_files,
                hmac_key=self._hmac_key,
                prior_fingerprints=prior_fps,
                detected_at=now_ts,
            )
            if prior_fps
            else preliminary_secrets
        )

        supply_chain_findings = analyze_supply_chain_risks(
            repo_full_name=repo_id.full_name,
            nodes=nodes,
            graph_stats=graph_stats,
            lifecycle_scripts=lifecycle_scripts,
            package_metadata=pkg_metadata,
        )

        risk_summary = compute_unified_risk_summary(
            nodes=nodes,
            graph_stats=graph_stats,
            vulnerabilities=vulnerabilities,
            secrets=secrets,
            supply_chain_findings=supply_chain_findings,
            files_analyzed=len(text_files),
        )

        is_partial = bool(
            truncated
            or fetch_failures
            or registry_error_count > 0
            or vuln_provider_failures
            or len(text_files) == 0
        )
        scan_status = "partial" if is_partial else "completed"
        recommendations = self._build_recommendations(
            vulnerabilities=vulnerabilities,
            secrets=secrets,
            supply_chain_findings=supply_chain_findings,
            graph_stats=graph_stats,
            fetch_failures=fetch_failures,
            truncated=truncated,
        )
        completed_at = self._wall_clock()
        report = DependencyIntelReport(
            scan_id=scan_id,
            submitted_target=raw_target.strip(),
            owner=repo_id.owner,
            repo_name=repo_id.repo,
            full_name=repo_id.full_name,
            canonical_url=repo_id.canonical_url,
            scan_status=scan_status,  # type: ignore[arg-type]
            graph_stats=graph_stats,
            nodes=nodes,
            edges=edges,
            package_metadata=pkg_metadata,
            vulnerabilities=vulnerabilities,
            not_affected_checks=not_affected_checks,
            secrets=secrets,
            supply_chain_findings=supply_chain_findings,
            risk_summary=risk_summary,
            provider_statuses=statuses,
            recommendations=recommendations,
            started_at=started_at,
            completed_at=completed_at,
        )
        await self._persist_and_notify(
            report, telegram_user_id=telegram_user_id, api_identity=api_identity
        )
        return report

    @staticmethod
    def _failed_report(
        *,
        scan_id: str,
        raw_target: str,
        repo: RepoIdentifier,
        statuses: list[ProviderStatusEntry],
        recommendation: str,
        started_at: datetime,
        completed_at: datetime,
    ) -> DependencyIntelReport:
        return DependencyIntelReport(
            scan_id=scan_id,
            submitted_target=raw_target.strip(),
            owner=repo.owner,
            repo_name=repo.repo,
            full_name=repo.full_name,
            canonical_url=repo.canonical_url,
            scan_status="failed",
            risk_summary=DependencyRiskSummary(
                coverage_notes=[recommendation],
                explanation="Scan could not run; risk remains UNKNOWN.",
            ),
            provider_statuses=statuses,
            recommendations=[recommendation],
            started_at=started_at,
            completed_at=completed_at,
        )

    @staticmethod
    def _build_recommendations(
        *,
        vulnerabilities: list[DependencyVulnerabilityMatch],
        secrets: list[SecretIntelFinding],
        supply_chain_findings: list[SupplyChainFinding],
        graph_stats: Any,
        fetch_failures: list[str],
        truncated: bool,
    ) -> list[str]:
        recs: list[str] = []
        kev_cnt = sum(1 for v in vulnerabilities if v.kev_listed)
        if kev_cnt:
            recs.append(
                f"Prioritize patching {kev_cnt} CISA KEV actively exploited vulnerability match(es)."
            )
        elif vulnerabilities:
            recs.append(
                f"Review {len(vulnerabilities)} dependency vulnerability finding(s) separating official CVSS severity from DELTA context priority."
            )
        if secrets:
            recs.append(
                f"Revoke and rotate {len(secrets)} credential exposure(s) immediately; raw values were masked locally and never transmitted."
            )
        high_sc = [f for f in supply_chain_findings if f.severity in {"CRITICAL", "HIGH"}]
        if high_sc:
            recs.append(
                f"Inspect {len(high_sc)} high-severity supply-chain indicator(s) (install hooks/untrusted URLs/missing public registry packages)."
            )
        if graph_stats.incomplete_coverage:
            recs.append(
                "Generate or commit lockfiles (poetry.lock, package-lock.json, Cargo.lock, composer.lock, etc.) for full transitive dependency graph visibility."
            )
        if truncated or fetch_failures:
            recs.append(
                "Partial repository retrieval occurred; inspect large directories or rate-limited fetches separately."
            )
        if not recs:
            recs.append(
                "No confirmed dependency CVEs, credential patterns, or high-risk supply-chain indicators detected; continue routine monitoring."
            )
        return recs

    async def _persist_and_notify(
        self,
        report: DependencyIntelReport,
        *,
        telegram_user_id: int | None,
        api_identity: str | None,
    ) -> None:
        if self._repo is not None and (
            telegram_user_id is not None or api_identity is not None
        ):
            vuln_pkg_count = len({v.node_id for v in report.vulnerabilities})
            payload = report.model_dump(mode="json")
            try:
                self._repo.save_dependency_scan(
                    scan_id=report.scan_id,
                    telegram_user_id=telegram_user_id,
                    api_identity=api_identity,
                    submitted_target=report.submitted_target,
                    full_name=report.full_name,
                    scan_status=report.scan_status,
                    overall_risk_score=report.risk_summary.overall_risk_score,
                    overall_risk_category=report.risk_summary.overall_risk_category.value,
                    dependency_risk_score=report.risk_summary.dependency_breakdown.score,
                    secret_exposure_score=report.risk_summary.secret_breakdown.score,
                    supply_chain_score=report.risk_summary.supply_chain_breakdown.score,
                    direct_count=report.graph_stats.direct_count,
                    transitive_count=report.graph_stats.transitive_count,
                    vulnerable_count=vuln_pkg_count,
                    secret_count=len(report.secrets),
                    supply_chain_count=len(report.supply_chain_findings),
                    report_payload=payload,
                    risk_breakdown_payload=report.risk_summary.model_dump(mode="json"),
                    node_rows=[
                        {
                            "node_id": n.node_id,
                            "ecosystem": n.ecosystem,
                            "package_name": n.package_name,
                            "normalized_name": n.normalized_name,
                            "declared_version": n.declared_version,
                            "resolved_version": n.resolved_version,
                            "classification": n.classification,
                            "scope": n.scope,
                            "source_manifest": n.source_manifest,
                            "resolution_status": n.resolution_status,
                            "payload": n.model_dump(mode="json"),
                        }
                        for n in report.nodes
                    ],
                    edge_rows=[
                        {
                            "parent_node_id": e.parent_node_id,
                            "child_node_id": e.child_node_id,
                            "depth": e.depth,
                            "source_manifest": e.source_manifest,
                            "payload": e.model_dump(mode="json"),
                        }
                        for e in report.edges
                    ],
                    vuln_rows=[
                        {
                            "node_id": v.node_id,
                            "cve_id": v.cve_id,
                            "ecosystem": v.ecosystem,
                            "package_name": v.package_name,
                            "resolved_version": v.resolved_version,
                            "match_confidence": v.match_confidence,
                            "kev_listed": v.kev_listed,
                            "delta_priority_score": v.delta_priority_score,
                            "payload": v.model_dump(mode="json"),
                        }
                        for v in report.vulnerabilities
                    ],
                    package_metadata_rows=[
                        {
                            "ecosystem": m.ecosystem,
                            "normalized_name": m.normalized_name,
                            "latest_version": m.latest_version,
                            "deprecated": m.deprecated,
                            "source_registry": m.source_registry,
                            "retrieved_at": m.retrieved_at.isoformat(),
                            "payload": m.model_dump(mode="json"),
                        }
                        for m in report.package_metadata
                    ],
                    secret_rows=[
                        {
                            "secret_type": s.secret_type,
                            "provider": s.provider,
                            "rule_id": s.rule_id,
                            "file_path": s.file_path,
                            "line_number": s.line_number,
                            "confidence": s.confidence.value,
                            "hmac_fingerprint": s.hmac_fingerprint,
                            "masked_evidence": s.masked_evidence,
                            "duplicate_status": s.duplicate_status,
                            "payload": s.model_dump(mode="json"),
                        }
                        for s in report.secrets
                    ],
                    supply_chain_rows=[
                        {
                            "finding_id": sc.finding_id,
                            "indicator_type": sc.indicator_type,
                            "package_name": sc.package_name,
                            "ecosystem": sc.ecosystem,
                            "severity": sc.severity,
                            "confidence": sc.confidence.value,
                            "payload": sc.model_dump(mode="json"),
                        }
                        for sc in report.supply_chain_findings
                    ],
                    created_at=report.completed_at,
                )
            except DatabaseError as exc:
                logger.error("Failed persisting M12 scan (%s).", type(exc).__name__)

        if self._n8n is not None:
            failed_provs = [
                st.provider_name
                for st in report.provider_statuses
                if st.status not in {"SUCCESS", "NOT_FOUND"}
            ]
            event = DependencyIntelEvent(
                scan_id=report.scan_id,
                repository=report.full_name,
                scan_status=report.scan_status,
                overall_risk_score=report.risk_summary.overall_risk_score,
                overall_risk_category=report.risk_summary.overall_risk_category,
                dependency_risk_score=report.risk_summary.dependency_breakdown.score,
                secret_exposure_score=report.risk_summary.secret_breakdown.score,
                supply_chain_score=report.risk_summary.supply_chain_breakdown.score,
                direct_count=report.graph_stats.direct_count,
                transitive_count=report.graph_stats.transitive_count,
                vulnerable_count=len({v.node_id for v in report.vulnerabilities}),
                kev_match_count=sum(1 for v in report.vulnerabilities if v.kev_listed),
                secret_count=len(report.secrets),
                supply_chain_finding_count=len(report.supply_chain_findings),
                failed_providers=failed_provs[:15],
                correlation_id=report.scan_id,
                occurred_at=report.completed_at,
            )
            try:
                await self._n8n.send_dependency_scan_event(event)
            except Exception as exc:  # noqa: BLE001
                logger.warning("n8n dependency event delivery failed (%s).", type(exc).__name__)


def export_dependency_report_json(report: DependencyIntelReport) -> bytes:
    """Serialize M12 DependencyIntelReport to indented UTF-8 JSON without exposing secrets."""
    return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False).encode(
        "utf-8"
    )


def _csv_safe(value: object) -> str:
    txt = str(value or "")
    if txt.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + txt
    return txt


def export_dependency_report_csv(report: DependencyIntelReport) -> bytes:
    """Serialize M12 vulnerabilities, masked secrets, and supply-chain findings into CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "section",
            "ecosystem_or_provider",
            "package_or_path",
            "version_or_line",
            "identifier_or_rule",
            "severity",
            "confidence_or_verdict",
            "summary_evidence",
        ]
    )
    for v in report.vulnerabilities:
        writer.writerow(
            [
                _csv_safe("vulnerability"),
                _csv_safe(v.ecosystem),
                _csv_safe(v.package_name),
                _csv_safe(v.resolved_version or "unresolved"),
                _csv_safe(v.cve_id),
                _csv_safe(f"CVSS:{v.cvss_severity}|DELTA:{v.delta_priority_level}"),
                _csv_safe(v.verdict),
                _csv_safe(f"EPSS={v.epss_score} KEV={v.kev_listed} | {v.remediation[:140]}"),
            ]
        )
    for s in report.secrets:
        writer.writerow(
            [
                _csv_safe("secret"),
                _csv_safe(s.provider),
                _csv_safe(s.file_path),
                _csv_safe(s.line_number),
                _csv_safe(s.rule_id),
                _csv_safe(s.severity),
                _csv_safe(s.confidence.value),
                _csv_safe(
                    f"{s.masked_evidence} (hmac:{s.hmac_fingerprint}) [{s.duplicate_status}]"
                ),
            ]
        )
    for sc in report.supply_chain_findings:
        writer.writerow(
            [
                _csv_safe("supply_chain"),
                _csv_safe(sc.ecosystem or "repo"),
                _csv_safe(sc.package_name or sc.manifest_path or report.full_name),
                _csv_safe(sc.manifest_path or ""),
                _csv_safe(sc.indicator_type),
                _csv_safe(sc.severity),
                _csv_safe(sc.confidence.value),
                _csv_safe(sc.evidence[:160]),
            ]
        )
    return buf.getvalue().encode("utf-8")


def format_telegram_dependency_report(report: DependencyIntelReport) -> str:
    rs = report.risk_summary
    gs = report.graph_stats
    score_txt = (
        f"{rs.overall_risk_score}/100 ({rs.overall_risk_category.value})"
        if rs.overall_risk_score is not None
        else f"N/A ({rs.overall_risk_category.value})"
    )
    lines = [
        f"<b>DELTA Dependency &amp; Secret Intelligence</b> — <code>{html_escape(report.full_name)}</code>",
        f"<b>Scan ID:</b> <code>{html_escape(report.scan_id)}</code>",
        f"<b>Status:</b> {html_escape(report.scan_status.upper())} | <b>Overall Risk:</b> {html_escape(score_txt)}",
        (
            f"<b>Sub-scores:</b> Dep={rs.dependency_breakdown.score} | "
            f"Secrets={rs.secret_breakdown.score} | SupplyChain={rs.supply_chain_breakdown.score}"
        ),
        (
            f"<b>Graph:</b> Direct={gs.direct_count} | Transitive={gs.transitive_count} | "
            f"Unresolved={gs.unresolved_count} | Conflicts={gs.conflict_count}"
        ),
        (
            f"<b>Findings:</b> CVEs={len(report.vulnerabilities)} | "
            f"Secrets={len(report.secrets)} (masked) | SupplyChain={len(report.supply_chain_findings)}"
        ),
    ]
    if gs.incomplete_coverage:
        lines.append(
            f"<b>Coverage Note:</b> {html_escape('; '.join(gs.coverage_notes[:2]))}"
        )
    if report.recommendations:
        lines.append(f"<b>Next Action:</b> {html_escape(report.recommendations[0])}")
    lines.append(
        f"Details: <code>/deps_vulns {html_escape(report.scan_id)}</code> | <code>/deps_secrets {html_escape(report.scan_id)}</code>"
    )
    return "\n".join(lines)
