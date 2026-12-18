from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from html import escape as html_escape
from uuid import uuid4

from core.discovery.models import DiscoveryReport
from core.domain_intel.models import DomainIntelReport
from core.domain_intel.network import validate_intel_target
from core.models import VulnerabilityEvent
from core.vulnerabilities.matcher import (
    evaluate_cve_match,
    extract_software_from_headers,
    extract_software_from_m8_m9,
    normalize_product_name,
)
from core.vulnerabilities.models import (
    AssessmentStatus,
    AssetImportance,
    CveRecord,
    MatchConfidence,
    SoftwareObservation,
    VulnerabilityAssessmentReport,
    VulnerabilityFinding,
    VulnerabilityProviderStatus,
    normalize_cve_id,
)
from core.vulnerabilities.prioritizer import prioritize_finding
from core.vulnerabilities.providers import (
    CisaKevClient,
    CveOrgClient,
    FirstEpssClient,
    NvdClient,
    merge_cve_records,
)
from database.connection import DatabaseError
from database.discovery_repository import DiscoveryRepository
from database.intel_repository import IntelRepository
from database.vulnerability_repository import VulnerabilityRepository
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)

_CONFIDENCE_RANK: dict[MatchConfidence, int] = {
    "confirmed_version_match": 4,
    "probable_product_match": 3,
    "possible_technology_match": 2,
    "insufficient_evidence": 1,
}

_PROVIDER_FAILURE_STATUSES = frozenset(
    {"unavailable", "timeout", "rate_limited", "error", "blocked_ssrf", "disabled"}
)


def _sanitized(value: str | None, max_len: int = 300) -> str:
    if not value:
        return "unknown"
    cleaned = "".join(ch if ch.isprintable() else " " for ch in value).strip()
    return cleaned[:max_len] or "unknown"


class VulnerabilityService:
    """Orchestrates M10 CVE lookups, passive asset correlation, prioritization, and persistence."""

    def __init__(
        self,
        *,
        nvd_client: NvdClient,
        kev_client: CisaKevClient,
        epss_client: FirstEpssClient,
        cve_org_client: CveOrgClient,
        vuln_repository: VulnerabilityRepository | None = None,
        intel_repository: IntelRepository | None = None,
        discovery_repository: DiscoveryRepository | None = None,
        n8n_client: N8nClient | None = None,
        enabled: bool = True,
        max_results: int = 20,
        max_products_per_assessment: int = 8,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._nvd = nvd_client
        self._kev = kev_client
        self._epss = epss_client
        self._cve_org = cve_org_client
        self._repo = vuln_repository
        self._intel_repo = intel_repository
        self._discovery_repo = discovery_repository
        self._n8n_client = n8n_client
        self._enabled = enabled
        self._max_results = max(1, min(max_results, 100))
        self._max_products = max(1, min(max_products_per_assessment, 20))
        self._wall_clock = wall_clock

    async def lookup_cve(
        self, cve_id: str
    ) -> tuple[CveRecord | None, list[VulnerabilityProviderStatus]]:
        """Look up a single CVE across NVD, CVE.org, CISA KEV, and FIRST EPSS."""
        norm_id = normalize_cve_id(cve_id)
        if not self._enabled:
            return None, [
                VulnerabilityProviderStatus(
                    provider_name="vulnerability_intel",
                    status="disabled",
                    error_message="Vulnerability intelligence module is disabled.",
                )
            ]

        (
            (nvd_rec, nvd_st),
            (org_rec, org_st),
            (kev_map, kev_st),
            (epss_map, epss_st),
        ) = await asyncio.gather(
            self._nvd.get_cve(norm_id),
            self._cve_org.get_cve(norm_id),
            self._kev.get_catalog_map(),
            self._epss.get_scores([norm_id]),
        )

        statuses = [nvd_st, org_st, kev_st, epss_st]
        merged = merge_cve_records(
            cve_id=norm_id,
            nvd=nvd_rec,
            cve_org=org_rec,
            epss=epss_map.get(norm_id),
            kev=kev_map.get(norm_id),
            retrieved_at=self._wall_clock(),
        )
        if merged is not None and self._repo is not None:
            try:
                self._repo.upsert_cve_record(
                    cve_id=merged.cve_id,
                    cvss_score=merged.cvss.score,
                    cvss_severity=merged.cvss.severity,
                    epss_score=merged.epss.epss_score,
                    kev_listed=merged.kev.listed,
                    record_payload=merged.model_dump(mode="json"),
                    updated_at=merged.retrieved_at,
                )
            except DatabaseError as exc:
                logger.warning("Failed persisting CVE record %s (%s).", norm_id, type(exc).__name__)
        return merged, statuses

    async def assess_target(
        self,
        raw_target: str,
        *,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
        software_hints: Sequence[SoftwareObservation] | None = None,
        http_headers: Mapping[str, str] | None = None,
        intel_scan_id: str | None = None,
        discovery_id: str | None = None,
        asset_importance: AssetImportance = "medium",
    ) -> VulnerabilityAssessmentReport:
        """Correlate target M8/M9 context and software metadata against CVE/KEV/EPSS feeds."""
        started_at = self._wall_clock()
        assessment_id = str(uuid4())

        detected = validate_intel_target(raw_target)
        target_norm = (detected.get("domain") or detected["normalized"]).strip()

        if not self._enabled:
            completed_at = self._wall_clock()
            report = VulnerabilityAssessmentReport(
                assessment_id=assessment_id,
                target=target_norm,
                assessment_status="failed",
                provider_statuses=[
                    VulnerabilityProviderStatus(
                        provider_name="vulnerability_intel",
                        status="disabled",
                        error_message="Vulnerability intelligence module is disabled.",
                    )
                ],
                recommendations=[
                    "Enable VULN_INTEL_ENABLED=true in environment settings to run vulnerability intelligence."
                ],
                started_at=started_at,
                completed_at=completed_at,
            )
            await self._persist_and_notify(
                report,
                telegram_user_id=telegram_user_id,
                api_identity=api_identity,
            )
            return report

        intel_report, discovery_report = await self._load_owned_context(
            target=target_norm,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
            intel_scan_id=intel_scan_id,
            discovery_id=discovery_id,
        )

        observations = self._collect_observations(
            target=target_norm,
            software_hints=software_hints,
            http_headers=http_headers,
            intel_report=intel_report,
            discovery_report=discovery_report,
            asset_importance=asset_importance,
        )

        has_m8_high_risk = bool(
            intel_report is not None
            and str(intel_report.risk_category.value).upper() in ("HIGH", "CRITICAL")
        )
        has_exposed_surface = bool(
            discovery_report is not None
            and (
                discovery_report.endpoint_count > 0
                or len(discovery_report.interesting_paths) > 0
            )
        )

        findings, statuses, _nvd_by_product = await self.correlate_software_observations(
            observations,
            has_m8_high_risk=has_m8_high_risk,
            has_exposed_surface=has_exposed_surface,
        )

        severity_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0, "UNKNOWN": 0}
        priority_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        kev_count = 0
        highest_score: int | None = None
        for finding in findings:
            sev = finding.cve.cvss.severity
            severity_dist[sev] = severity_dist.get(sev, 0) + 1
            lvl = finding.priority.delta_priority_level
            priority_dist[lvl] = priority_dist.get(lvl, 0) + 1
            if finding.cve.kev.listed:
                kev_count += 1
            if highest_score is None or finding.priority.delta_priority_score > highest_score:
                highest_score = finding.priority.delta_priority_score

        assessment_status = self._compute_assessment_status(statuses, has_observations=bool(observations))
        recommendations = self._build_recommendations(
            observations=observations,
            findings=findings,
            statuses=statuses,
            kev_count=kev_count,
        )

        completed_at = self._wall_clock()
        report = VulnerabilityAssessmentReport(
            assessment_id=assessment_id,
            target=target_norm,
            assessment_status=assessment_status,
            software_observations=observations,
            findings=findings,
            severity_distribution=severity_dist,
            priority_distribution=priority_dist,
            kev_match_count=kev_count,
            highest_priority_score=highest_score,
            provider_statuses=statuses,
            recommendations=recommendations,
            started_at=started_at,
            completed_at=completed_at,
        )
        await self._persist_and_notify(
            report,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
        )
        return report

    async def correlate_software_observations(
        self,
        observations: Sequence[SoftwareObservation],
        *,
        has_m8_high_risk: bool = False,
        has_exposed_surface: bool = False,
        max_products: int | None = None,
    ) -> tuple[
        list[VulnerabilityFinding],
        list[VulnerabilityProviderStatus],
        dict[str, list[CveRecord]],
    ]:
        """Correlate SoftwareObservations against NVD, CISA KEV, and FIRST EPSS (reused by M10 & M12)."""
        statuses: list[VulnerabilityProviderStatus] = []
        kev_map, kev_status = await self._kev.get_catalog_map()
        statuses.append(kev_status)

        unique_products = self._extract_unique_query_products(
            observations, max_products=max_products
        )
        nvd_by_product: dict[str, list[CveRecord]] = {}
        if unique_products:
            search_tasks = [
                self._nvd.search_product(prod, max_results=self._max_results)
                for prod in unique_products
            ]
            search_results = await asyncio.gather(*search_tasks, return_exceptions=True)
            for prod, res in zip(unique_products, search_results, strict=True):
                if isinstance(res, BaseException):
                    logger.warning("NVD search raised for %s (%s)", prod, type(res).__name__)
                    statuses.append(
                        VulnerabilityProviderStatus(
                            provider_name=f"NVD:{prod}",
                            status="error",
                            error_message="Provider request failed unexpectedly.",
                        )
                    )
                    continue
                recs, st = res
                statuses.append(st)
                nvd_by_product[prod] = recs

        best_matches: dict[
            tuple[str, str],
            tuple[CveRecord, SoftwareObservation, MatchConfidence, str],
        ] = {}
        for obs in observations:
            _, norm_prod = normalize_product_name(obs.product)
            candidates = nvd_by_product.get(norm_prod, [])
            for cve in candidates:
                verdict = evaluate_cve_match(obs, cve)
                if verdict is None:
                    continue
                confidence, reason = verdict
                key = (cve.cve_id, obs.asset_identifier)
                existing = best_matches.get(key)
                if (
                    existing is None
                    or _CONFIDENCE_RANK[confidence] > _CONFIDENCE_RANK[existing[2]]
                ):
                    best_matches[key] = (cve, obs, confidence, reason)

        matched_cve_ids = sorted({item[0].cve_id for item in best_matches.values()})
        epss_map = {}
        if matched_cve_ids:
            epss_map, epss_status = await self._epss.get_scores(matched_cve_ids)
            statuses.append(epss_status)

        now = self._wall_clock()
        findings: list[VulnerabilityFinding] = []
        persisted_cves: set[str] = set()
        for cve_base, obs, confidence, reason in best_matches.values():
            enriched = merge_cve_records(
                cve_id=cve_base.cve_id,
                nvd=cve_base,
                cve_org=None,
                epss=epss_map.get(cve_base.cve_id),
                kev=kev_map.get(cve_base.cve_id),
                retrieved_at=now,
            )
            if enriched is None:
                continue
            if self._repo is not None and enriched.cve_id not in persisted_cves:
                persisted_cves.add(enriched.cve_id)
                try:
                    self._repo.upsert_cve_record(
                        cve_id=enriched.cve_id,
                        cvss_score=enriched.cvss.score,
                        cvss_severity=enriched.cvss.severity,
                        epss_score=enriched.epss.epss_score,
                        kev_listed=enriched.kev.listed,
                        record_payload=enriched.model_dump(mode="json"),
                        updated_at=now,
                    )
                except DatabaseError as exc:
                    logger.warning(
                        "Failed persisting CVE %s (%s).",
                        enriched.cve_id,
                        type(exc).__name__,
                    )
            findings.append(
                prioritize_finding(
                    enriched,
                    obs,
                    confidence,
                    reason,
                    has_m8_high_risk=has_m8_high_risk,
                    has_exposed_surface=has_exposed_surface,
                )
            )

        findings.sort(
            key=lambda item: (
                -item.priority.delta_priority_score,
                -int(item.cve.kev.listed),
                item.cve.cve_id,
            )
        )
        return findings, statuses, nvd_by_product

    async def _load_owned_context(
        self,
        *,
        target: str,
        telegram_user_id: int | None,
        api_identity: str | None,
        intel_scan_id: str | None,
        discovery_id: str | None,
    ) -> tuple[DomainIntelReport | None, DiscoveryReport | None]:
        intel_report: DomainIntelReport | None = None
        discovery_report: DiscoveryReport | None = None

        if self._intel_repo is not None:
            try:
                raw_intel: dict[str, object] | None = None
                if api_identity is not None:
                    if intel_scan_id:
                        raw_intel = self._intel_repo.get_api_intel_report(
                            intel_scan_id, api_identity
                        )
                    else:
                        recent = self._intel_repo.get_recent_api_intel_for_target(
                            target, api_identity, limit=1
                        )
                        if recent:
                            raw_intel = recent[0]
                elif telegram_user_id is not None and intel_scan_id:
                    raw_intel = self._intel_repo.get_user_intel_report(
                        intel_scan_id, telegram_user_id
                    )
                if raw_intel is not None:
                    intel_report = DomainIntelReport.model_validate(raw_intel)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Could not load M8 context (%s).", type(exc).__name__)

        if self._discovery_repo is not None:
            try:
                raw_disc: dict[str, object] | None = None
                if api_identity is not None:
                    if discovery_id:
                        raw_disc = self._discovery_repo.get_api_discovery_report(
                            discovery_id, api_identity
                        )
                    else:
                        items, _ = self._discovery_repo.list_api_discovery_scans(
                            api_identity, root_domain=target, limit=1
                        )
                        if items:
                            raw_disc = self._discovery_repo.get_api_discovery_report(
                                str(items[0]["discovery_id"]), api_identity
                            )
                elif telegram_user_id is not None and discovery_id:
                    raw_disc = self._discovery_repo.get_user_discovery_report(
                        discovery_id, telegram_user_id
                    )
                if raw_disc is not None:
                    discovery_report = DiscoveryReport.model_validate(raw_disc)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Could not load M9 context (%s).", type(exc).__name__)

        return intel_report, discovery_report

    @staticmethod
    def _collect_observations(
        *,
        target: str,
        software_hints: Sequence[SoftwareObservation] | None,
        http_headers: Mapping[str, str] | None,
        intel_report: DomainIntelReport | None,
        discovery_report: DiscoveryReport | None,
        asset_importance: AssetImportance,
    ) -> list[SoftwareObservation]:
        merged: dict[tuple[str, str, str], SoftwareObservation] = {}

        def _add(obs: SoftwareObservation) -> None:
            _, norm_prod = normalize_product_name(obs.product)
            normalized_obs = obs.model_copy(
                update={
                    "vendor": obs.vendor,
                    "product": norm_prod,
                }
            )
            key = (
                normalized_obs.asset_identifier.lower(),
                normalized_obs.product.lower(),
                (normalized_obs.version or "").lower(),
            )
            merged.setdefault(key, normalized_obs)

        if software_hints:
            for item in software_hints:
                _add(item)
        if http_headers:
            for item in extract_software_from_headers(
                http_headers,
                asset_identifier=target,
                asset_importance=asset_importance,
            ):
                _add(item)
        for item in extract_software_from_m8_m9(
            target=target,
            intel_report=intel_report,
            discovery_report=discovery_report,
            asset_importance=asset_importance,
        ):
            _add(item)

        return list(merged.values())

    def _extract_unique_query_products(
        self,
        observations: Sequence[SoftwareObservation],
        *,
        max_products: int | None = None,
    ) -> list[str]:
        limit = max_products if max_products is not None else self._max_products
        seen: list[str] = []
        seen_set: set[str] = set()
        for obs in observations:
            _, norm_prod = normalize_product_name(obs.product)
            if norm_prod and norm_prod not in seen_set:
                seen_set.add(norm_prod)
                seen.append(norm_prod)
                if len(seen) >= limit:
                    break
        return seen

    @staticmethod
    def _compute_assessment_status(
        statuses: Sequence[VulnerabilityProviderStatus],
        *,
        has_observations: bool,
    ) -> AssessmentStatus:
        if not statuses:
            return "completed" if not has_observations else "failed"
        failed = [s for s in statuses if s.status.lower() in _PROVIDER_FAILURE_STATUSES]
        succeeded = [s for s in statuses if s.status.lower() not in _PROVIDER_FAILURE_STATUSES]
        if failed and not succeeded:
            return "failed"
        if failed:
            return "partial"
        return "completed"

    @staticmethod
    def _build_recommendations(
        *,
        observations: Sequence[SoftwareObservation],
        findings: Sequence[VulnerabilityFinding],
        statuses: Sequence[VulnerabilityProviderStatus],
        kev_count: int,
    ) -> list[str]:
        recs: list[str] = []
        if kev_count > 0:
            recs.append(
                f"Immediate triage recommended: {kev_count} matched CVE(s) appear in the CISA Known Exploited Vulnerabilities (KEV) catalog."
            )
        confirmed = sum(
            1 for f in findings if f.match_confidence == "confirmed_version_match"
        )
        unconfirmed = len(findings) - confirmed
        if confirmed > 0:
            recs.append(
                f"Verify patch levels for {confirmed} confirmed version-matched finding(s) against vendor advisories."
            )
        if unconfirmed > 0:
            recs.append(
                f"Manually confirm deployed software versions for {unconfirmed} probable/possible technology match(es) before scheduling remediation."
            )
        if not observations:
            recs.append(
                "No software versions or technology signatures were passively identified; submit explicit software hints or run M8/M9 collection first."
            )
        elif not findings:
            recs.append(
                "No CVE correlations matched the observed software inventory; missing intelligence does not prove the asset is vulnerability-free."
            )
        failed_provs = [
            s.provider_name
            for s in statuses
            if s.status.lower() in _PROVIDER_FAILURE_STATUSES
        ]
        if failed_provs:
            recs.append(
                f"One or more feeds degraded ({', '.join(failed_provs)}); re-run when external intelligence feeds recover."
            )
        return recs

    async def _persist_and_notify(
        self,
        report: VulnerabilityAssessmentReport,
        *,
        telegram_user_id: int | None,
        api_identity: str | None,
    ) -> None:
        if self._repo is not None and (
            telegram_user_id is not None or api_identity is not None
        ):
            try:
                finding_rows = [
                    {
                        "cve_id": f.cve.cve_id,
                        "asset_identifier": f.asset_identifier,
                        "vendor": f.software.vendor,
                        "product": f.software.product,
                        "detected_version": f.software.version,
                        "match_confidence": f.match_confidence,
                        "cvss_score": f.cve.cvss.score,
                        "cvss_severity": f.cve.cvss.severity,
                        "epss_score": f.cve.epss.epss_score,
                        "kev_listed": f.cve.kev.listed,
                        "delta_priority_score": f.priority.delta_priority_score,
                        "delta_priority_level": f.priority.delta_priority_level,
                        "payload": f.model_dump(mode="json"),
                    }
                    for f in report.findings
                ]
                self._repo.save_assessment(
                    assessment_id=report.assessment_id,
                    telegram_user_id=telegram_user_id,
                    api_identity=api_identity,
                    target=report.target,
                    assessment_status=report.assessment_status,
                    finding_count=len(report.findings),
                    kev_count=report.kev_match_count,
                    highest_priority=report.highest_priority_score,
                    report_payload=report.model_dump(mode="json"),
                    findings=finding_rows,
                    created_at=report.completed_at,
                )
            except DatabaseError as exc:
                logger.warning(
                    "Failed to save vulnerability assessment %s (%s).",
                    report.assessment_id,
                    type(exc).__name__,
                )

        if self._n8n_client is not None:
            failed_provs = [
                s.provider_name
                for s in report.provider_statuses
                if s.status.lower() in _PROVIDER_FAILURE_STATUSES
            ]
            high_cves = [
                f.cve.cve_id
                for f in report.findings
                if f.priority.delta_priority_level in ("CRITICAL", "HIGH")
                or f.cve.kev.listed
            ][:10]
            event = VulnerabilityEvent(
                assessment_id=report.assessment_id,
                target=report.target,
                assessment_status=report.assessment_status,
                finding_count=len(report.findings),
                kev_match_count=report.kev_match_count,
                highest_priority_score=report.highest_priority_score,
                high_priority_cves=high_cves,
                failed_providers=failed_provs,
                correlation_id=report.assessment_id,
                occurred_at=report.completed_at,
            )
            try:
                await self._n8n_client.send_vulnerability_event(event)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Failed sending vulnerability n8n event (%s).",
                    type(exc).__name__,
                )


def format_telegram_cve_report(
    cve: CveRecord | None,
    statuses: Sequence[VulnerabilityProviderStatus],
    cve_id: str,
) -> str:
    """Format a safe HTML Telegram response for /cve lookups."""
    if cve is None:
        status_summary = ", ".join(f"{s.provider_name}:{s.status}" for s in statuses)
        return (
            f"<b>DELTA CVE Lookup</b>\n"
            f"CVE: <code>{html_escape(cve_id)}</code>\n"
            f"Result: Not found or unavailable across feeds ({html_escape(status_summary)})."
        )

    cvss_text = (
        f"{cve.cvss.score:.1f} ({cve.cvss.severity})"
        if cve.cvss.score is not None
        else f"Unknown ({cve.cvss.severity})"
    )
    epss_text = (
        f"{cve.epss.epss_score * 100:.2f}% (pct {cve.epss.percentile * 100:.1f}%)"
        if cve.epss.epss_score is not None and cve.epss.percentile is not None
        else f"{cve.epss.epss_score * 100:.2f}%"
        if cve.epss.epss_score is not None
        else "Unknown"
    )
    kev_text = (
        f"LISTED (added {html_escape(_sanitized(cve.kev.date_added, 32))}, due {html_escape(_sanitized(cve.kev.due_date, 32))})"
        if cve.kev.listed
        else "Not in CISA KEV"
    )
    products_text = (
        ", ".join(html_escape(_sanitized(p, 60)) for p in cve.affected_products[:5])
        or "Unspecified"
    )
    desc = html_escape(_sanitized(cve.description, 320))
    refs = "\n".join(
        f"• {html_escape(ref)}" for ref in cve.references[:3]
    ) or "• None listed"

    return (
        f"<b>DELTA CVE Intelligence: {html_escape(cve.cve_id)}</b>\n"
        f"CVSS: {html_escape(cvss_text)}\n"
        f"EPSS: {html_escape(epss_text)}\n"
        f"CISA KEV: {kev_text}\n"
        f"Affected Products: {products_text}\n"
        f"Sources: {html_escape(', '.join(cve.sources) or 'unknown')}\n"
        f"Summary: {desc}\n"
        f"References:\n{refs}"
    )


def format_telegram_vuln_report(report: VulnerabilityAssessmentReport) -> str:
    """Format a safe HTML Telegram summary for /vulns and /vulnreport."""
    lines = [
        "<b>DELTA Vulnerability Assessment</b>",
        f"ID: <code>{html_escape(report.assessment_id)}</code>",
        f"Target: <code>{html_escape(_sanitized(report.target, 180))}</code>",
        f"Status: {html_escape(report.assessment_status.upper())}",
        f"Observed Software: {len(report.software_observations)} | Findings: {len(report.findings)} | KEV Matches: {report.kev_match_count}",
        f"Highest DELTA Priority: {report.highest_priority_score if report.highest_priority_score is not None else 'N/A'}",
    ]
    if report.findings:
        lines.append("\n<b>Top Findings:</b>")
        for f in report.findings[:5]:
            cvss_part = (
                f"CVSS {f.cve.cvss.score:.1f}"
                if f.cve.cvss.score is not None
                else "CVSS N/A"
            )
            kev_flag = " [KEV]" if f.cve.kev.listed else ""
            lines.append(
                f"• <code>{html_escape(f.cve.cve_id)}</code>{kev_flag} — "
                f"Priority {f.priority.delta_priority_score} ({f.priority.delta_priority_level}) | "
                f"{cvss_part} | {html_escape(f.match_confidence)} "
                f"({html_escape(_sanitized(f.software.product, 40))})"
            )
    if report.recommendations:
        lines.append("\n<b>Next Actions:</b>")
        for rec in report.recommendations[:3]:
            lines.append(f"• {html_escape(_sanitized(rec, 200))}")
    lines.append(
        f"\nUse <code>/vulnreport {html_escape(report.assessment_id)}</code> to re-fetch this report."
    )
    return "\n".join(lines)
