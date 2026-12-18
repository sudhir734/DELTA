from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from html import escape as html_escape
from typing import Any
from uuid import uuid4

from core.dependency_intel.models import DependencyIntelReport
from core.dependency_intel.service import DependencyIntelService
from core.discovery.models import DiscoveryReport
from core.discovery.service import DiscoveryService
from core.domain_intel.models import DomainIntelReport
from core.domain_intel.service import DomainIntelService
from core.models import MonitoringEvent
from core.monitoring.alerts import evaluate_alert_for_detection
from core.monitoring.assets import normalize_monitored_asset_target
from core.monitoring.baselines import (
    build_baseline_snapshot,
    compute_snapshot_hash,
    make_versioned_baseline,
)
from core.monitoring.change_detector import detect_baseline_changes
from core.monitoring.hunter import (
    detect_explainable_anomalies,
    evaluate_hunting_rules,
    validate_rule_conditions,
)
from core.monitoring.models import (
    AlertDeliveryRecord,
    AlertSeverity,
    AssetBaseline,
    AssetImportance,
    AssetType,
    HuntRunResult,
    MonitoredAsset,
    MonitoringAlert,
    MonitoringExecution,
    MonitoringJob,
    MonitoringModule,
    MonitoringProfile,
    MonitoringRunOutcome,
    MonitoringStatus,
    OwnershipStatus,
    SensitivityLevel,
    ThreatHuntingRule,
    TriggerType,
)
from core.monitoring.profiles import build_custom_profile, resolve_profile_id_alias
from core.repo_scanner.models import RepoScanReport
from core.repo_scanner.service import RepoScannerService
from core.unified_intel.entities import sanitize_text_for_secrets
from core.unified_intel.models import GraphSnapshot
from core.unified_intel.service import UnifiedInvestigationService
from core.vulnerabilities.models import (
    SoftwareObservation,
    VulnerabilityAssessmentReport,
)
from core.vulnerabilities.service import VulnerabilityService
from database.investigation_repository import make_tenant_scope
from database.monitoring_repository import (
    DuplicateMonitoringJobError,
    MonitoringRepository,
)
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)

_SEV_ORDER: dict[AlertSeverity, int] = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class TenantLimitError(ValueError):
    """Raised when a tenant exceeds its configured asset or job limit."""


class ContinuousMonitoringService:
    """Orchestrates M14 asset management, persistent scheduling, baseline diffs, hunting, alerts, and M13 escalation."""

    def __init__(
        self,
        *,
        monitoring_repository: MonitoringRepository,
        domain_intel_service: DomainIntelService | None = None,
        discovery_service: DiscoveryService | None = None,
        vulnerability_service: VulnerabilityService | None = None,
        repo_scanner_service: RepoScannerService | None = None,
        dependency_intel_service: DependencyIntelService | None = None,
        unified_investigation_service: UnifiedInvestigationService | None = None,
        n8n_client: N8nClient | None = None,
        enabled: bool = True,
        workers: int = 3,
        max_assets_per_tenant: int = 100,
        max_jobs_per_tenant: int = 5,
        max_execution_seconds: int = 300,
        default_interval_hours: int = 24,
        max_provider_requests: int = 25,
        alert_cooldown_minutes: int = 60,
        max_retries: int = 3,
        data_retention_days: int = 90,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._repo = monitoring_repository
        self._domain_intel = domain_intel_service
        self._discovery = discovery_service
        self._vuln = vulnerability_service
        self._repo_scanner = repo_scanner_service
        self._deps = dependency_intel_service
        self._m13 = unified_investigation_service
        self._n8n = n8n_client
        self._enabled = enabled
        self._workers = max(1, min(workers, 16))
        self._worker_semaphore = asyncio.Semaphore(self._workers)
        self._max_assets_per_tenant = max(1, max_assets_per_tenant)
        self._max_jobs_per_tenant = max(1, max_jobs_per_tenant)
        self._max_execution_seconds = max(10, min(max_execution_seconds, 3600))
        self._default_interval_hours = max(1, min(default_interval_hours, 720))
        self._max_provider_requests = max(1, min(max_provider_requests, 200))
        self._alert_cooldown_minutes = max(1, min(alert_cooldown_minutes, 10080))
        self._max_retries = max(0, min(max_retries, 10))
        self._retention_days = max(1, data_retention_days)
        self._wall_clock = wall_clock
        self._worker_id = f"delta-mon-{uuid4().hex[:8]}"

    @property
    def is_enabled(self) -> bool:
        return self._enabled

    @property
    def workers(self) -> int:
        return self._workers

    # ------------------------------------------------------------------
    # Assets & Profiles
    # ------------------------------------------------------------------
    async def register_asset(
        self,
        *,
        raw_target: str,
        asset_type: AssetType | None = None,
        display_name: str | None = None,
        description: str = "",
        importance: AssetImportance = "medium",
        profile_id: str = "builtin:standard",
        interval_hours: int | None = None,
        ownership_status: OwnershipStatus = "declared",
        ownership_evidence: str = "",
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
    ) -> MonitoredAsset:
        if not self._enabled:
            raise RuntimeError("Continuous monitoring engine is disabled.")
        scope = make_tenant_scope(telegram_user_id=telegram_user_id, api_identity=api_identity)
        owner_label = f"api:{api_identity}" if api_identity is not None else f"tg:{telegram_user_id}"

        norm_type, norm_id, canon_disp = normalize_monitored_asset_target(
            raw_target, explicit_type=asset_type
        )

        count = await asyncio.to_thread(self._repo.count_tenant_assets, tenant_scope=scope)
        if count >= self._max_assets_per_tenant:
            raise TenantLimitError(
                f"Tenant asset registration limit reached ({self._max_assets_per_tenant})."
            )

        resolved_pid = resolve_profile_id_alias(profile_id)
        prof = await asyncio.to_thread(self._repo.get_profile, resolved_pid, tenant_scope=scope)
        if prof is None:
            raise ValueError(f"Unknown monitoring profile '{profile_id}'.")

        safe_interval = max(1, min(interval_hours or prof.interval_hours, 720))
        now = self._wall_clock()
        asset = MonitoredAsset(
            asset_id=f"ast-{uuid4().hex[:16]}",
            tenant_scope=scope,
            owner_label=owner_label,
            asset_type=norm_type,
            normalized_identifier=norm_id,
            display_name=(display_name.strip() if display_name and display_name.strip() else canon_disp)[:512],
            description=description,
            importance=importance,
            monitoring_status="active",
            ownership_status=ownership_status,
            ownership_evidence=ownership_evidence,
            profile_id=prof.profile_id,
            interval_hours=safe_interval,
            next_run_at=now,
            created_at=now,
            updated_at=now,
        )
        return await asyncio.to_thread(
            self._repo.create_asset,
            asset=asset,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
        )

    async def update_asset(
        self,
        *,
        asset_id: str,
        tenant_scope: str,
        display_name: str | None = None,
        description: str | None = None,
        importance: AssetImportance | None = None,
        monitoring_status: MonitoringStatus | None = None,
        ownership_status: OwnershipStatus | None = None,
        ownership_evidence: str | None = None,
        profile_id: str | None = None,
        interval_hours: int | None = None,
    ) -> MonitoredAsset | None:
        resolved_pid: str | None = None
        if profile_id is not None:
            resolved_pid = resolve_profile_id_alias(profile_id)
            prof = await asyncio.to_thread(self._repo.get_profile, resolved_pid, tenant_scope=tenant_scope)
            if prof is None:
                raise ValueError(f"Unknown monitoring profile '{profile_id}'.")
        safe_interval = max(1, min(interval_hours, 720)) if interval_hours is not None else None
        return await asyncio.to_thread(
            self._repo.update_asset,
            asset_id=asset_id,
            tenant_scope=tenant_scope,
            display_name=display_name,
            description=description,
            importance=importance,
            monitoring_status=monitoring_status,
            ownership_status=ownership_status,
            ownership_evidence=ownership_evidence,
            profile_id=resolved_pid,
            interval_hours=safe_interval,
            updated_at=self._wall_clock(),
        )

    async def create_custom_profile(
        self,
        *,
        tenant_scope: str,
        name: str,
        modules: list[MonitoringModule],
        interval_hours: int,
        max_duration_seconds: int = 300,
        max_provider_requests: int = 25,
        sensitivity: SensitivityLevel = "medium",
        alert_threshold: AlertSeverity = "LOW",
        max_retries: int = 3,
    ) -> MonitoringProfile:
        prof = build_custom_profile(
            tenant_scope=tenant_scope,
            name=name,
            modules=modules,
            interval_hours=interval_hours,
            max_duration_seconds=max_duration_seconds,
            max_provider_requests=max_provider_requests,
            sensitivity=sensitivity,
            alert_threshold=alert_threshold,
            max_retries=max_retries,
            hard_max_execution_seconds=self._max_execution_seconds,
            hard_max_provider_requests=self._max_provider_requests,
            hard_max_retries=self._max_retries,
            now=self._wall_clock(),
        )
        return await asyncio.to_thread(self._repo.save_profile, prof)

    async def create_hunting_rule(
        self,
        *,
        tenant_scope: str,
        name: str,
        description: str,
        category: str,
        severity: AlertSeverity,
        conditions: dict[str, Any],
        data_sources: list[str],
        recommended_action: str,
        enabled: bool = True,
    ) -> ThreatHuntingRule:
        clean_cond = validate_rule_conditions(conditions)
        now = self._wall_clock()
        rule = ThreatHuntingRule(
            rule_id=f"HUNT-CUSTOM-{uuid4().hex[:8].upper()}",
            tenant_scope=tenant_scope,
            name=sanitize_text_for_secrets(name)[:160],
            description=sanitize_text_for_secrets(description)[:1000],
            category=category.strip()[:64] or "custom",
            severity=severity,
            enabled=enabled,
            rule_version=1,
            min_confidence="MEDIUM",
            conditions=clean_cond,
            data_sources=[s.strip()[:32] for s in data_sources[:10] if s.strip()] or ["M8"],
            recommended_action=sanitize_text_for_secrets(recommended_action)[:500],
            is_builtin=False,
            created_at=now,
            updated_at=now,
        )
        return await asyncio.to_thread(self._repo.save_hunting_rule, rule)

    # ------------------------------------------------------------------
    # Persistent Scheduling, Job Queue, Execution & Recovery
    # ------------------------------------------------------------------
    async def enqueue_and_run_asset(
        self,
        *,
        asset_id: str,
        tenant_scope: str,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
        trigger_type: TriggerType = "manual",
        allow_duplicate: bool = False,
        execute_now: bool = True,
    ) -> MonitoringJob | MonitoringRunOutcome:
        if not self._enabled:
            raise RuntimeError("Continuous monitoring engine is disabled.")

        asset = await asyncio.to_thread(self._repo.get_asset, asset_id, tenant_scope=tenant_scope)
        if asset is None:
            raise LookupError("Monitored asset not found for this tenant.")
        if asset.monitoring_status == "disabled" and trigger_type == "scheduled":
            raise ValueError("Monitoring is disabled for this asset.")

        active_jobs = await asyncio.to_thread(self._repo.count_active_jobs, tenant_scope=tenant_scope)
        if active_jobs >= self._max_jobs_per_tenant:
            raise TenantLimitError(
                f"Tenant active monitoring job limit reached ({self._max_jobs_per_tenant})."
            )

        prof = await asyncio.to_thread(self._repo.get_profile, asset.profile_id, tenant_scope=tenant_scope)
        if prof is None:
            prof = await asyncio.to_thread(self._repo.get_profile, "builtin:standard", tenant_scope=tenant_scope)
        assert prof is not None

        now = self._wall_clock()
        job = MonitoringJob(
            job_id=f"job-{uuid4().hex[:16]}",
            tenant_scope=tenant_scope,
            asset_id=asset.asset_id,
            profile_id=prof.profile_id,
            trigger_type=trigger_type,
            status="PENDING",
            max_retries=min(prof.max_retries, self._max_retries),
            scheduled_for=now,
            created_at=now,
        )
        await asyncio.to_thread(self._repo.create_job, job, allow_duplicate=allow_duplicate)
        if not execute_now:
            return job
        return await self.execute_job(
            job_id=job.job_id,
            tenant_scope=tenant_scope,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
        )

    async def execute_job(
        self,
        *,
        job_id: str,
        tenant_scope: str,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
    ) -> MonitoringRunOutcome:
        job_existing = await asyncio.to_thread(self._repo.get_job, job_id, tenant_scope=tenant_scope)
        if job_existing is None:
            raise LookupError("Monitoring job not found for this tenant.")
        asset = await asyncio.to_thread(self._repo.get_asset, job_existing.asset_id, tenant_scope=tenant_scope)
        if asset is None:
            raise LookupError("Monitored asset not found.")
        prof = await asyncio.to_thread(self._repo.get_profile, job_existing.profile_id, tenant_scope=tenant_scope)
        if prof is None:
            prof = await asyncio.to_thread(self._repo.get_profile, "builtin:standard", tenant_scope=tenant_scope)
        assert prof is not None

        lease_sec = min(prof.max_duration_seconds, self._max_execution_seconds) + 30
        async with self._worker_semaphore:
            leased = await asyncio.to_thread(
                self._repo.acquire_job_lease,
                job_id=job_id,
                worker_id=self._worker_id,
                lease_seconds=lease_sec,
                now=self._wall_clock(),
            )
            if leased is None:
                raise DuplicateMonitoringJobError("Monitoring job is already claimed, cancelled, or finished.")

            started = self._wall_clock()
            await asyncio.to_thread(
                self._repo.record_asset_run_outcome,
                asset_id=asset.asset_id,
                tenant_scope=tenant_scope,
                last_status="running",
                attempted_at=started,
                succeeded_at=None,
                next_run_at=None,
            )

            timeout_sec = min(prof.max_duration_seconds, self._max_execution_seconds)
            try:
                outcome = await asyncio.wait_for(
                    self._execute_monitoring_pipeline(
                        job=leased,
                        asset=asset,
                        profile=prof,
                        telegram_user_id=telegram_user_id,
                        api_identity=api_identity,
                        started_at=started,
                    ),
                    timeout=timeout_sec,
                )
                return outcome
            except TimeoutError:
                ended = self._wall_clock()
                err = f"Monitoring execution exceeded bounded timeout ({timeout_sec}s)."
                failed_job = await asyncio.to_thread(
                    self._repo.complete_job,
                    job_id=leased.job_id,
                    lock_token=leased.lock_token,
                    status="FAILED",
                    error_message=err,
                    completed_at=ended,
                )
                exe = await asyncio.to_thread(
                    self._repo.save_execution,
                    MonitoringExecution(
                        execution_id=f"exe-{uuid4().hex[:16]}",
                        job_id=leased.job_id,
                        tenant_scope=tenant_scope,
                        asset_id=asset.asset_id,
                        status="FAILED",
                        duration_ms=int((ended - started).total_seconds() * 1000),
                        provider_requests_used=0,
                        provider_statuses={"execution": "TIMEOUT"},
                        errors=[err],
                        started_at=started,
                        completed_at=ended,
                    ),
                )
                await asyncio.to_thread(
                    self._repo.record_asset_run_outcome,
                    asset_id=asset.asset_id,
                    tenant_scope=tenant_scope,
                    last_status="failed",
                    attempted_at=started,
                    succeeded_at=None,
                    next_run_at=ended + timedelta(hours=asset.interval_hours),
                )
                return MonitoringRunOutcome(job=failed_job or leased, execution=exe)
            except Exception as exc:  # noqa: BLE001
                ended = self._wall_clock()
                err = sanitize_text_for_secrets(f"Monitoring pipeline error ({type(exc).__name__})")
                failed_job = await asyncio.to_thread(
                    self._repo.complete_job,
                    job_id=leased.job_id,
                    lock_token=leased.lock_token,
                    status="FAILED",
                    error_message=err,
                    completed_at=ended,
                )
                exe = await asyncio.to_thread(
                    self._repo.save_execution,
                    MonitoringExecution(
                        execution_id=f"exe-{uuid4().hex[:16]}",
                        job_id=leased.job_id,
                        tenant_scope=tenant_scope,
                        asset_id=asset.asset_id,
                        status="FAILED",
                        duration_ms=int((ended - started).total_seconds() * 1000),
                        provider_requests_used=0,
                        provider_statuses={"execution": "FAILED"},
                        errors=[err],
                        started_at=started,
                        completed_at=ended,
                    ),
                )
                await asyncio.to_thread(
                    self._repo.record_asset_run_outcome,
                    asset_id=asset.asset_id,
                    tenant_scope=tenant_scope,
                    last_status="failed",
                    attempted_at=started,
                    succeeded_at=None,
                    next_run_at=ended + timedelta(hours=asset.interval_hours),
                )
                return MonitoringRunOutcome(job=failed_job or leased, execution=exe)

    async def _execute_monitoring_pipeline(
        self,
        *,
        job: MonitoringJob,
        asset: MonitoredAsset,
        profile: MonitoringProfile,
        telegram_user_id: int | None,
        api_identity: str | None,
        started_at: datetime,
    ) -> MonitoringRunOutcome:
        scope = job.tenant_scope
        req_budget = min(profile.max_provider_requests, self._max_provider_requests)
        reqs_used = 0
        provider_statuses: dict[str, str] = {}
        errors: list[str] = []

        # Infer owner arguments from scope if caller omitted explicit creds (e.g. scheduler recovery)
        tg_uid = telegram_user_id
        api_id = api_identity
        if tg_uid is None and api_id is None:
            if scope.startswith("tg:"):
                tg_uid = int(scope.split(":", 1)[1])
            elif scope.startswith("api:"):
                api_id = scope.split(":", 1)[1]

        m8_rep: DomainIntelReport | None = None
        m9_rep: DiscoveryReport | None = None
        m10_rep: VulnerabilityAssessmentReport | None = None
        m11_rep: RepoScanReport | None = None
        m12_rep: DependencyIntelReport | None = None
        m13_graph: GraphSnapshot | None = None

        modules = set(profile.modules)

        # M8: Domain, subdomain, IP, URL passive/active intelligence
        if (
            "m8_domain_ip" in modules
            and asset.asset_type in {"domain", "subdomain", "ipv4", "ipv6", "url"}
            and self._domain_intel is not None
            and reqs_used < req_budget
        ):
            reqs_used += 1
            try:
                m8_rep = await self._domain_intel.analyze(
                    asset.normalized_identifier,
                    telegram_user_id=tg_uid,
                    api_identity=api_id,
                )
                provider_statuses["M8"] = m8_rep.scan_status
            except Exception as exc:  # noqa: BLE001
                provider_statuses["M8"] = "FAILED"
                errors.append(f"M8 failure ({type(exc).__name__})")

        # M9: Subdomain & hidden URL discovery
        if (
            "m9_discovery" in modules
            and asset.asset_type in {"domain", "subdomain", "url"}
            and self._discovery is not None
            and reqs_used < req_budget
        ):
            reqs_used += 1
            try:
                target_for_m9 = (
                    asset.normalized_identifier.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
                    if asset.asset_type == "url"
                    else asset.normalized_identifier
                )
                m9_rep = await self._discovery.discover(
                    target_for_m9,
                    include_crawl=True,
                    telegram_user_id=tg_uid,
                    api_identity=api_id,
                )
                provider_statuses["M9"] = m9_rep.discovery_status
            except Exception as exc:  # noqa: BLE001
                provider_statuses["M9"] = "FAILED"
                errors.append(f"M9 failure ({type(exc).__name__})")

        # M10: Vulnerability monitoring
        if (
            "m10_vulnerabilities" in modules
            and asset.asset_type in {"domain", "subdomain", "ipv4", "ipv6", "url"}
            and self._vuln is not None
            and reqs_used < req_budget
        ):
            reqs_used += 1
            try:
                m10_rep = await self._vuln.assess_target(
                    asset.normalized_identifier,
                    intel_scan_id=m8_rep.scan_id if m8_rep else None,
                    discovery_id=m9_rep.discovery_id if m9_rep else None,
                    asset_importance=asset.importance,
                    telegram_user_id=tg_uid,
                    api_identity=api_id,
                )
                provider_statuses["M10"] = m10_rep.assessment_status
            except Exception as exc:  # noqa: BLE001
                provider_statuses["M10"] = "FAILED"
                errors.append(f"M10 failure ({type(exc).__name__})")
        elif (
            "m10_vulnerabilities" in modules
            and asset.asset_type == "software_package"
            and self._vuln is not None
            and reqs_used < req_budget
        ):
            reqs_used += 1
            try:
                prod_name = asset.normalized_identifier.split(":", 1)[-1]
                obs = SoftwareObservation(
                    asset_identifier=asset.normalized_identifier,
                    product=prod_name,
                    evidence_source="analyst_input",
                    confidence="HIGH",
                )
                findings, p_stats, _ = await self._vuln.correlate_software_observations([obs])
                completed = self._wall_clock()
                m10_rep = VulnerabilityAssessmentReport(
                    assessment_id=f"m10-pkg-{uuid4().hex[:12]}",
                    target=asset.normalized_identifier,
                    assessment_status="completed" if findings is not None else "partial",
                    software_observations=[obs],
                    findings=findings,
                    provider_statuses=p_stats,
                    started_at=started_at,
                    completed_at=completed,
                )
                provider_statuses["M10"] = m10_rep.assessment_status
            except Exception as exc:  # noqa: BLE001
                provider_statuses["M10"] = "FAILED"
                errors.append(f"M10 package failure ({type(exc).__name__})")

        # M11: Repository static & hash scanning
        if (
            "m11_repo" in modules
            and asset.asset_type == "repository"
            and self._repo_scanner is not None
            and reqs_used < req_budget
        ):
            reqs_used += 1
            try:
                m11_rep = await self._repo_scanner.scan_repository(
                    asset.normalized_identifier,
                    telegram_user_id=tg_uid,
                    api_identity=api_id,
                )
                provider_statuses["M11"] = m11_rep.scan_status
            except Exception as exc:  # noqa: BLE001
                provider_statuses["M11"] = "FAILED"
                errors.append(f"M11 failure ({type(exc).__name__})")

        # M12: Dependency, supply-chain & secret intelligence
        if (
            ("m12_dependencies" in modules or "m12_secrets" in modules)
            and asset.asset_type == "repository"
            and self._deps is not None
            and reqs_used < req_budget
        ):
            reqs_used += 1
            try:
                m12_rep = await self._deps.scan_repository(
                    asset.normalized_identifier,
                    include_registry=("m12_dependencies" in modules),
                    include_vulnerabilities=("m12_dependencies" in modules or "m10_vulnerabilities" in modules),
                    telegram_user_id=tg_uid,
                    api_identity=api_id,
                )
                provider_statuses["M12"] = m12_rep.scan_status
            except Exception as exc:  # noqa: BLE001
                provider_statuses["M12"] = "FAILED"
                errors.append(f"M12 failure ({type(exc).__name__})")

        # M13: Graph snapshot enrichment
        if "m13_correlation" in modules and self._m13 is not None:
            try:
                m13_graph = await asyncio.to_thread(
                    self._m13.build_graph_snapshot,
                    tenant_scope=scope,
                    seed_entity_ids=[f"{asset.asset_type}:{asset.normalized_identifier}"],
                    max_depth=3,
                    max_nodes=100,
                    max_edges=250,
                )
                provider_statuses["M13"] = "completed"
            except Exception as exc:  # noqa: BLE001
                provider_statuses["M13"] = "FAILED"
                errors.append(f"M13 failure ({type(exc).__name__})")

        exec_id = f"exe-{uuid4().hex[:16]}"
        now = self._wall_clock()
        snapshot, source_refs, observations = build_baseline_snapshot(
            asset_id=asset.asset_id,
            tenant_scope=scope,
            execution_id=exec_id,
            m8_report=m8_rep,
            m9_report=m9_rep,
            m10_report=m10_rep,
            m11_report=m11_rep,
            m12_report=m12_rep,
            m13_graph=m13_graph,
            observed_at=now,
        )

        # Previous baselines
        history_baselines = await asyncio.to_thread(
            self._repo.list_baselines, asset.asset_id, tenant_scope=scope, limit=5
        )
        prev_baseline = history_baselines[0] if history_baselines else None
        prev_version = prev_baseline.version if prev_baseline else 0

        # Persist baseline version (only create a new version when hash differs or first baseline)
        new_hash = compute_snapshot_hash(snapshot)
        if prev_baseline is None or prev_baseline.snapshot_hash != new_hash:
            current_baseline = make_versioned_baseline(
                asset_id=asset.asset_id,
                tenant_scope=scope,
                previous_version=prev_version,
                snapshot=snapshot,
                source_refs=source_refs,
                created_at=now,
            )
            await asyncio.to_thread(self._repo.save_baseline_version, current_baseline)
        else:
            current_baseline = prev_baseline

        # Deterministic change detection against previous baseline
        changes = (
            detect_baseline_changes(
                asset_id=asset.asset_id,
                tenant_scope=scope,
                execution_id=exec_id,
                prev_snapshot=prev_baseline.snapshot,
                curr_snapshot=snapshot,
                prev_version=prev_baseline.version,
                curr_version=current_baseline.version,
                source_refs=source_refs,
                detected_at=now,
            )
            if prev_baseline is not None
            else []
        )

        historical_changes, _ = await asyncio.to_thread(
            self._repo.list_changes, tenant_scope=scope, asset_id=asset.asset_id, limit=100
        )

        rules = await asyncio.to_thread(self._repo.list_hunting_rules, tenant_scope=scope)
        detections = evaluate_hunting_rules(
            tenant_scope=scope,
            asset_id=asset.asset_id,
            execution_id=exec_id,
            hunt_id=None,
            rules=rules,
            snapshot=snapshot,
            changes=changes,
            historical_changes=historical_changes,
            source_refs=source_refs,
            detected_at=now,
        )
        anomalies = detect_explainable_anomalies(
            tenant_scope=scope,
            asset_id=asset.asset_id,
            execution_id=exec_id,
            hunt_id=None,
            curr_snapshot=snapshot,
            changes=changes,
            historical_baselines=history_baselines,
            detected_at=now,
        )

        all_dets = detections + anomalies

        # Alert evaluation, dedup, cooldown & M13 investigation escalation
        alerts: list[MonitoringAlert] = []
        investigation_id: str | None = None
        for det in all_dets:
            existing_alert = await asyncio.to_thread(
                self._repo.get_active_alert_by_dedup_key,
                det.dedup_key,
                tenant_scope=scope,
            )
            alert_obj, should_notify, _reason = evaluate_alert_for_detection(
                detection=det,
                importance=asset.importance,
                alert_threshold=profile.alert_threshold,
                cooldown_minutes=self._alert_cooldown_minutes,
                existing_matching_alert=existing_alert,
                now=now,
            )
            if alert_obj is None:
                continue

            # Auto-escalate HIGH/CRITICAL alerts into M13 Unified Investigation if configured
            if (
                alert_obj.severity in {"HIGH", "CRITICAL"}
                and self._m13 is not None
                and self._m13.is_enabled
                and alert_obj.investigation_id is None
                and investigation_id is None
            ):
                try:
                    inv_rep = await self._m13.create_investigation(
                        title=f"M14 Alert: {asset.display_name} — {alert_obj.title[:80]}",
                        description=f"Auto-escalated from monitoring job {job.job_id}: {alert_obj.description[:300]}",
                        priority="CRITICAL" if alert_obj.severity == "CRITICAL" else "HIGH",
                        initial_targets=(
                            [asset.normalized_identifier]
                            if asset.asset_type in {"domain", "subdomain", "ipv4", "ipv6", "url", "repository", "asn", "software_package"}
                            else []
                        ),
                        run_missing_scans=False,
                        telegram_user_id=tg_uid,
                        api_identity=api_id,
                    )
                    investigation_id = inv_rep.investigation.investigation_id
                    await self._m13.add_manual_evidence(
                        investigation_id=investigation_id,
                        tenant_scope=scope,
                        entity_id=None,
                        evidence_type="external_reference",
                        summary=f"M14 {alert_obj.severity} alert ({det.rule_id}): {alert_obj.description[:250]}",
                        source_record_ref=f"m14:alert:{alert_obj.alert_id}",
                        confidence=det.confidence,
                        payload={"alert_id": alert_obj.alert_id, "changes": [c.change_type for c in changes[:10]]},
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("M13 escalation failed gracefully (%s).", type(exc).__name__)

            if investigation_id and not alert_obj.investigation_id:
                alert_obj = alert_obj.model_copy(update={"investigation_id": investigation_id})
            alert_obj = alert_obj.model_copy(
                update={"delivery_status": "delivered" if should_notify else "suppressed"}
            )
            alerts.append(alert_obj)

        # Save execution, observations, changes, detections, alerts BEFORE completing job (so FK matches!)
        has_any_success = bool(snapshot.available_subsystems) or not provider_statuses
        final_exec_status: str = (
            "FAILED"
            if (errors and not snapshot.available_subsystems)
            else ("PARTIAL" if errors else "COMPLETED")
        )
        ended = self._wall_clock()
        duration_ms = max(0, int((ended - started_at).total_seconds() * 1000))
        exe = MonitoringExecution(
            execution_id=exec_id,
            job_id=job.job_id,
            tenant_scope=scope,
            asset_id=asset.asset_id,
            status=final_exec_status,  # type: ignore[arg-type]
            duration_ms=duration_ms,
            provider_requests_used=reqs_used,
            changes_detected=len(changes),
            detections_triggered=len(all_dets),
            alerts_created=len(alerts),
            provider_statuses=provider_statuses,
            errors=errors,
            started_at=started_at,
            completed_at=ended,
        )
        await asyncio.to_thread(self._repo.save_execution, exe)
        await asyncio.to_thread(self._repo.save_observations, observations)
        await asyncio.to_thread(self._repo.save_changes, changes)
        await asyncio.to_thread(self._repo.save_detections, all_dets)
        for al in alerts:
            await asyncio.to_thread(self._repo.upsert_alert, al)
            await asyncio.to_thread(
                self._repo.add_alert_delivery,
                AlertDeliveryRecord(
                    delivery_id=f"dlv-{uuid4().hex[:16]}",
                    alert_id=al.alert_id,
                    tenant_scope=scope,
                    channel="n8n" if self._n8n else "internal",
                    status="delivered" if al.delivery_status == "delivered" else "suppressed",
                    detail=f"Priority {al.priority_score}, occurrence #{al.occurrence_count}",
                    delivered_at=ended,
                ),
            )

        completed_job = await asyncio.to_thread(
            self._repo.complete_job,
            job_id=job.job_id,
            lock_token=job.lock_token,
            status=final_exec_status,
            error_message="; ".join(errors)[:500] if errors else None,
            completed_at=ended,
        )

        # Derive last risk category safely without overwriting with bogus safe when nothing ran
        highest_sev: AlertSeverity = "INFORMATIONAL"
        for a in alerts:
            if _SEV_ORDER.get(a.severity, 0) > _SEV_ORDER.get(highest_sev, 0):
                highest_sev = a.severity
        last_risk = (
            highest_sev
            if alerts
            else (
                m8_rep.risk_category.value
                if m8_rep is not None
                else (
                    m11_rep.risk_summary.risk_category.value
                    if m11_rep is not None
                    else asset.last_risk_category
                )
            )
        )
        asset_last_status = "completed" if final_exec_status == "COMPLETED" else ("partial" if final_exec_status == "PARTIAL" else "failed")
        await asyncio.to_thread(
            self._repo.record_asset_run_outcome,
            asset_id=asset.asset_id,
            tenant_scope=scope,
            last_status=asset_last_status,  # type: ignore[arg-type]
            last_risk_category=last_risk,
            attempted_at=started_at,
            succeeded_at=ended if has_any_success else None,
            next_run_at=ended + timedelta(hours=asset.interval_hours),
        )

        # Emit n8n event for qualifying monitoring outcomes (never crash job if n8n fails)
        if self._n8n is not None and (changes or alerts or final_exec_status != "COMPLETED"):
            ev_type: Any = (
                "monitoring_alert_created"
                if alerts
                else ("asset_change_detected" if changes else "monitoring_execution_completed")
            )
            try:
                await self._n8n.send_monitoring_event(
                    MonitoringEvent(
                        event_type=ev_type,
                        asset_id=asset.asset_id,
                        target=asset.normalized_identifier,
                        job_id=job.job_id,
                        execution_status=final_exec_status,
                        changes_count=len(changes),
                        detections_count=len(all_dets),
                        alerts_count=len(alerts),
                        highest_severity=highest_sev,
                        alert_ids=[a.alert_id for a in alerts[:10]],
                        investigation_id=investigation_id,
                        summary=sanitize_text_for_secrets(
                            f"{asset.display_name}: {len(changes)} change(s), {len(all_dets)} detection(s), {len(alerts)} alert(s)."
                        )[:500],
                        correlation_id=job.job_id,
                        occurred_at=ended,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("n8n monitoring webhook error suppressed (%s).", type(exc).__name__)

        return MonitoringRunOutcome(
            job=completed_job or job,
            execution=exe,
            baseline=current_baseline,
            changes=changes,
            detections=detections,
            anomalies=anomalies,
            alerts=alerts,
            investigation_id=investigation_id,
        )

    # ------------------------------------------------------------------
    # Threat Hunting Ad-Hoc Execution
    # ------------------------------------------------------------------
    async def run_threat_hunt(
        self,
        *,
        target: str,
        tenant_scope: str,
        asset_id: str | None = None,
        rule_ids: Sequence[str] = (),
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
        create_investigation_on_match: bool = True,
    ) -> HuntRunResult:
        if not self._enabled:
            raise RuntimeError("Continuous monitoring engine is disabled.")
        now = self._wall_clock()
        hunt_id = f"hunt-{uuid4().hex[:16]}"
        tg_uid = telegram_user_id
        api_id = api_identity
        if tg_uid is None and api_id is None:
            if tenant_scope.startswith("tg:"):
                tg_uid = int(tenant_scope.split(":", 1)[1])
            elif tenant_scope.startswith("api:"):
                api_id = tenant_scope.split(":", 1)[1]

        norm_type, norm_id, _ = normalize_monitored_asset_target(target)
        asset = (
            await asyncio.to_thread(self._repo.get_asset, asset_id, tenant_scope=tenant_scope)
            if asset_id
            else await asyncio.to_thread(
                self._repo.find_asset_by_identifier,
                tenant_scope=tenant_scope,
                asset_type=norm_type,
                normalized_identifier=norm_id,
            )
        )

        # Gather baseline or execute fresh safe collection when no registered asset exists yet
        m8_rep: DomainIntelReport | None = None
        m9_rep: DiscoveryReport | None = None
        m10_rep: VulnerabilityAssessmentReport | None = None
        m11_rep: RepoScanReport | None = None
        m12_rep: DependencyIntelReport | None = None

        if norm_type in {"domain", "subdomain", "ipv4", "ipv6", "url"}:
            if self._domain_intel is not None:
                try:
                    m8_rep = await self._domain_intel.analyze(
                        norm_id, telegram_user_id=tg_uid, api_identity=api_id
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Hunt M8 lookup failed (%s).", type(exc).__name__)
            if self._discovery is not None and norm_type in {"domain", "subdomain"}:
                try:
                    m9_rep = await self._discovery.discover(
                        norm_id, include_crawl=False, telegram_user_id=tg_uid, api_identity=api_id
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Hunt M9 lookup failed (%s).", type(exc).__name__)
            if self._vuln is not None:
                try:
                    m10_rep = await self._vuln.assess_target(
                        norm_id,
                        intel_scan_id=m8_rep.scan_id if m8_rep else None,
                        discovery_id=m9_rep.discovery_id if m9_rep else None,
                        telegram_user_id=tg_uid,
                        api_identity=api_id,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Hunt M10 lookup failed (%s).", type(exc).__name__)
        elif norm_type == "repository":
            if self._repo_scanner is not None:
                try:
                    m11_rep = await self._repo_scanner.scan_repository(
                        norm_id, telegram_user_id=tg_uid, api_identity=api_id
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Hunt M11 lookup failed (%s).", type(exc).__name__)
            if self._deps is not None:
                try:
                    m12_rep = await self._deps.scan_repository(
                        norm_id, telegram_user_id=tg_uid, api_identity=api_id
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Hunt M12 lookup failed (%s).", type(exc).__name__)

        snapshot, source_refs, _ = build_baseline_snapshot(
            asset_id=asset.asset_id if asset else hunt_id,
            tenant_scope=tenant_scope,
            m8_report=m8_rep,
            m9_report=m9_rep,
            m10_report=m10_rep,
            m11_report=m11_rep,
            m12_report=m12_rep,
            observed_at=now,
        )

        history_baselines: list[AssetBaseline] = []
        changes = []
        historical_changes = []
        if asset is not None:
            history_baselines = await asyncio.to_thread(
                self._repo.list_baselines, asset.asset_id, tenant_scope=tenant_scope, limit=5
            )
            if history_baselines:
                changes = detect_baseline_changes(
                    asset_id=asset.asset_id,
                    tenant_scope=tenant_scope,
                    execution_id=None,
                    prev_snapshot=history_baselines[0].snapshot,
                    curr_snapshot=snapshot,
                    prev_version=history_baselines[0].version,
                    curr_version=history_baselines[0].version + 1,
                    source_refs=source_refs,
                    detected_at=now,
                )
            historical_changes, _ = await asyncio.to_thread(
                self._repo.list_changes, tenant_scope=tenant_scope, asset_id=asset.asset_id, limit=100
            )

        all_rules = await asyncio.to_thread(self._repo.list_hunting_rules, tenant_scope=tenant_scope)
        selected_rules = (
            [r for r in all_rules if r.rule_id in set(rule_ids)]
            if rule_ids
            else all_rules
        )
        detections = evaluate_hunting_rules(
            tenant_scope=tenant_scope,
            asset_id=asset.asset_id if asset else None,
            execution_id=None,
            hunt_id=hunt_id,
            rules=selected_rules,
            snapshot=snapshot,
            changes=changes,
            historical_changes=historical_changes,
            source_refs=source_refs,
            detected_at=now,
        )
        anomalies = detect_explainable_anomalies(
            tenant_scope=tenant_scope,
            asset_id=asset.asset_id if asset else None,
            execution_id=None,
            hunt_id=hunt_id,
            curr_snapshot=snapshot,
            changes=changes,
            historical_baselines=history_baselines,
            detected_at=now,
        )

        combined = detections + anomalies
        await asyncio.to_thread(self._repo.save_detections, combined)

        alerts_created: list[MonitoringAlert] = []
        investigation_id: str | None = None
        for det in combined:
            existing = await asyncio.to_thread(
                self._repo.get_active_alert_by_dedup_key, det.dedup_key, tenant_scope=tenant_scope
            )
            al, _, _ = evaluate_alert_for_detection(
                detection=det,
                importance=asset.importance if asset else "medium",
                alert_threshold="MEDIUM",
                cooldown_minutes=self._alert_cooldown_minutes,
                existing_matching_alert=existing,
                now=now,
            )
            if al is not None:
                alerts_created.append(al)

        if (
            create_investigation_on_match
            and any(a.severity in {"HIGH", "CRITICAL"} for a in alerts_created)
            and self._m13 is not None
            and self._m13.is_enabled
        ):
            try:
                inv = await self._m13.create_investigation(
                    title=f"M14 Threat Hunt: {norm_id}",
                    description=f"Triggered during hunt {hunt_id} ({len(detections)} rules, {len(anomalies)} anomalies).",
                    priority="HIGH",
                    initial_targets=[norm_id] if norm_type != "organization" else [],
                    run_missing_scans=False,
                    telegram_user_id=tg_uid,
                    api_identity=api_id,
                )
                investigation_id = inv.investigation.investigation_id
            except Exception as exc:  # noqa: BLE001
                logger.warning("Hunt M13 investigation creation failed (%s).", type(exc).__name__)

        for al in alerts_created:
            upd = al.model_copy(
                update={
                    "investigation_id": investigation_id or al.investigation_id,
                    "delivery_status": "delivered",
                }
            )
            await asyncio.to_thread(self._repo.upsert_alert, upd)

        result = HuntRunResult(
            hunt_id=hunt_id,
            tenant_scope=tenant_scope,
            target=norm_id,
            asset_id=asset.asset_id if asset else None,
            rules_evaluated=len([r for r in selected_rules if r.enabled]),
            detections=detections,
            anomalies=anomalies,
            alerts_created=alerts_created,
            investigation_id=investigation_id,
            status="completed" if snapshot.available_subsystems else "partial",
            executed_at=now,
        )
        await asyncio.to_thread(self._repo.save_hunt_result, result)
        return result

    # ------------------------------------------------------------------
    # Persistent Scheduler Sweep & Recovery
    # ------------------------------------------------------------------
    async def run_due_schedules(
        self,
        *,
        tenant_scope: str | None = None,
        now: datetime | None = None,
        limit: int = 20,
    ) -> list[MonitoringRunOutcome]:
        """Acquire global scheduler lease, recover stale jobs, prune expired telemetry, and run due assets."""
        if not self._enabled:
            return []
        ts = (now or self._wall_clock()).astimezone(UTC)
        acquired = await asyncio.to_thread(
            self._repo.try_acquire_scheduler_lock,
            owner_id=self._worker_id,
            ttl_seconds=60,
            now=ts,
        )
        if not acquired:
            return []

        await asyncio.to_thread(
            self._repo.recover_stale_jobs, now=ts, tenant_scope=tenant_scope
        )
        await asyncio.to_thread(
            self._repo.prune_old_records, retention_days=self._retention_days, now=ts
        )

        due_assets = await asyncio.to_thread(
            self._repo.list_due_assets, now=ts, tenant_scope=tenant_scope, limit=limit
        )
        outcomes: list[MonitoringRunOutcome] = []
        for asset in due_assets:
            try:
                res = await self.enqueue_and_run_asset(
                    asset_id=asset.asset_id,
                    tenant_scope=asset.tenant_scope,
                    trigger_type="scheduled",
                    allow_duplicate=False,
                    execute_now=True,
                )
                if isinstance(res, MonitoringRunOutcome):
                    outcomes.append(res)
            except (DuplicateMonitoringJobError, TenantLimitError, ValueError) as exc:
                logger.info("Skipped scheduled asset %s (%s).", asset.asset_id, type(exc).__name__)
        return outcomes

    async def attach_alert_to_investigation(
        self,
        *,
        alert_id: str,
        tenant_scope: str,
        investigation_id: str | None = None,
    ) -> MonitoringAlert:
        alert = await asyncio.to_thread(self._repo.get_alert, alert_id, tenant_scope=tenant_scope)
        if alert is None:
            raise LookupError("Alert not found for this tenant.")
        if self._m13 is None or not self._m13.is_enabled:
            raise RuntimeError("M13 unified investigation service is unavailable.")

        tg_uid = int(tenant_scope.split(":", 1)[1]) if tenant_scope.startswith("tg:") else None
        api_id = tenant_scope.split(":", 1)[1] if tenant_scope.startswith("api:") else None
        asset = (
            await asyncio.to_thread(self._repo.get_asset, alert.asset_id, tenant_scope=tenant_scope)
            if alert.asset_id
            else None
        )

        if investigation_id:
            ev = await self._m13.add_manual_evidence(
                investigation_id=investigation_id,
                tenant_scope=tenant_scope,
                entity_id=None,
                evidence_type="external_reference",
                summary=f"M14 Alert ({alert.severity}): {alert.title} — {alert.description[:250]}",
                source_record_ref=f"m14:alert:{alert.alert_id}",
                confidence="HIGH",
                payload={"alert_id": alert.alert_id, "asset_id": alert.asset_id},
            )
            if ev is None:
                raise LookupError("Target investigation not found for this tenant.")
            target_inv_id = investigation_id
        else:
            targets = (
                [asset.normalized_identifier]
                if asset and asset.asset_type != "organization"
                else []
            )
            inv = await self._m13.create_investigation(
                title=f"Investigation: {alert.title[:96]}",
                description=f"Escalated from M14 alert {alert.alert_id}: {alert.description[:400]}",
                priority="CRITICAL" if alert.severity == "CRITICAL" else "HIGH" if alert.severity == "HIGH" else "MEDIUM",
                initial_targets=targets,
                run_missing_scans=False,
                telegram_user_id=tg_uid,
                api_identity=api_id,
            )
            target_inv_id = inv.investigation.investigation_id

        updated = await asyncio.to_thread(
            self._repo.update_alert_status,
            alert_id=alert.alert_id,
            tenant_scope=tenant_scope,
            new_status=alert.status,
            investigation_id=target_inv_id,
            now=self._wall_clock(),
        )
        assert updated is not None
        return updated


def format_telegram_monitoring_report(
    *,
    asset: MonitoredAsset,
    baseline: AssetBaseline | None,
    changes: Sequence[Any],
    alerts: Sequence[MonitoringAlert],
) -> str:
    """Render an HTML-safe, bounded Telegram monitoring report (never exposes plaintext secrets)."""
    lines = [
        f"<b>DELTA M14 Monitoring Report</b> — <code>{html_escape(asset.display_name)}</code>",
        f"<b>Asset ID:</b> <code>{html_escape(asset.asset_id)}</code> | <b>Type:</b> {html_escape(asset.asset_type)}",
        f"<b>Status:</b> {html_escape(asset.monitoring_status)} ({html_escape(asset.last_status)}) | <b>Importance:</b> {html_escape(asset.importance.upper())}",
        f"<b>Risk Band:</b> {html_escape(asset.last_risk_category)} | <b>Ownership:</b> {html_escape(asset.ownership_status)}",
        f"<b>Baseline Version:</b> {baseline.version if baseline else 'none'} | <b>Subsystems:</b> {html_escape(', '.join(baseline.snapshot.available_subsystems) if baseline else 'none')}",
        f"<b>Recent Changes ({len(changes)}):</b>",
    ]
    for chg in list(changes)[:6]:
        lines.append(
            f"- [{html_escape(chg.severity)}] <b>{html_escape(chg.change_type)}</b> ({html_escape(chg.source_subsystem)}): {html_escape(chg.new_summary[:140])}"
        )
    if not changes:
        lines.append("- No changes detected in recent monitoring cycles.")

    lines.append(f"<b>Active/Recent Alerts ({len(alerts)}):</b>")
    for al in list(alerts)[:5]:
        lines.append(
            f"- [{html_escape(al.severity)} P{al.priority_score}] <code>{html_escape(al.alert_id)}</code> {html_escape(al.title[:80])} ({html_escape(al.status)})"
        )
    if not alerts:
        lines.append("- No open alerts for this asset.")
    return "\n".join(lines)
