import asyncio
import logging
import math

import httpx

from core.models import (
    DependencyIntelEvent,
    DiscoveryEvent,
    DomainIntelEvent,
    InvestigationEvent,
    MonitoringEvent,
    ProviderHealthEvent,
    RepoScanEvent,
    SecurityEvent,
    VulnerabilityEvent,
)
from database.models import ScanRecord

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT_SECONDS = 5.0
_MAX_TIMEOUT_SECONDS = 10.0
_SCAN_EVENT_SUFFIX = "/delta/scan-event"
_PROVIDER_EVENT_SUFFIX = "/delta/provider-event"
_SECURITY_EVENT_SUFFIX = "/delta/security-event"
_DOMAIN_INTEL_EVENT_SUFFIX = "/delta/domain-intel-event"
_DISCOVERY_EVENT_SUFFIX = "/delta/discovery-event"
_VULNERABILITY_EVENT_SUFFIX = "/delta/vulnerability-event"
_REPO_SCAN_EVENT_SUFFIX = "/delta/repo-scan-event"
_DEPENDENCY_EVENT_SUFFIX = "/delta/dependency-event"
_INVESTIGATION_EVENT_SUFFIX = "/delta/investigation-event"
_MONITORING_EVENT_SUFFIX = "/delta/monitoring-event"
_PROVIDER_SUMMARY_FIELDS = (
    "malicious",
    "suspicious",
    "harmless",
    "undetected",
    "timeout",
    "reputation",
)


def _derive_webhook_url(
    scan_webhook_url: str | None,
    explicit_url: str | None,
    target_suffix: str,
) -> str | None:
    if explicit_url:
        cleaned = explicit_url.strip()
        if cleaned:
            return cleaned
    if not scan_webhook_url:
        return None
    stripped = scan_webhook_url.strip().rstrip("/")
    if stripped.endswith(_SCAN_EVENT_SUFFIX):
        prefix = stripped[: -len(_SCAN_EVENT_SUFFIX)]
        return f"{prefix}{target_suffix}"
    return None


class N8nClient:
    def __init__(
        self,
        webhook_url: str | None,
        webhook_secret: str | None,
        *,
        provider_webhook_url: str | None = None,
        security_webhook_url: str | None = None,
        domain_intel_webhook_url: str | None = None,
        discovery_webhook_url: str | None = None,
        vulnerability_webhook_url: str | None = None,
        repo_webhook_url: str | None = None,
        dependency_webhook_url: str | None = None,
        investigation_webhook_url: str | None = None,
        monitoring_webhook_url: str | None = None,
        monitoring_webhook_secret: str | None = None,
        timeout: float = _DEFAULT_TIMEOUT_SECONDS,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not math.isfinite(timeout) or not 0 < timeout <= _MAX_TIMEOUT_SECONDS:
            raise ValueError("n8n webhook timeout must be between 0 and 10 seconds.")
        self._webhook_url = webhook_url.strip() if webhook_url else None
        self._webhook_secret = webhook_secret.strip() if webhook_secret else None
        self._provider_webhook_url = _derive_webhook_url(
            self._webhook_url, provider_webhook_url, _PROVIDER_EVENT_SUFFIX
        )
        self._security_webhook_url = _derive_webhook_url(
            self._webhook_url, security_webhook_url, _SECURITY_EVENT_SUFFIX
        )
        self._domain_intel_webhook_url = _derive_webhook_url(
            self._webhook_url,
            domain_intel_webhook_url,
            _DOMAIN_INTEL_EVENT_SUFFIX,
        )
        self._discovery_webhook_url = _derive_webhook_url(
            self._webhook_url,
            discovery_webhook_url,
            _DISCOVERY_EVENT_SUFFIX,
        )
        self._vulnerability_webhook_url = _derive_webhook_url(
            self._webhook_url,
            vulnerability_webhook_url,
            _VULNERABILITY_EVENT_SUFFIX,
        )
        self._repo_webhook_url = _derive_webhook_url(
            self._webhook_url,
            repo_webhook_url,
            _REPO_SCAN_EVENT_SUFFIX,
        )
        self._dependency_webhook_url = _derive_webhook_url(
            self._webhook_url,
            dependency_webhook_url,
            _DEPENDENCY_EVENT_SUFFIX,
        )
        self._investigation_webhook_url = _derive_webhook_url(
            self._webhook_url,
            investigation_webhook_url,
            _INVESTIGATION_EVENT_SUFFIX,
        )
        self._monitoring_webhook_url = _derive_webhook_url(
            self._webhook_url,
            monitoring_webhook_url,
            _MONITORING_EVENT_SUFFIX,
        )
        self._monitoring_webhook_secret = (
            monitoring_webhook_secret.strip()
            if monitoring_webhook_secret
            else None
        )
        self._timeout = timeout
        self._transport = transport
        self._http_client: httpx.AsyncClient | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None

    def _get_client(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if (
            self._http_client is None
            or self._http_client.is_closed
            or self._client_loop is not loop
        ):
            self._http_client = httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
            )
            self._client_loop = loop
        return self._http_client

    async def aclose(self) -> None:
        client = self._http_client
        self._http_client = None
        self._client_loop = None
        if client is not None and not client.is_closed:
            try:
                await client.aclose()
            except RuntimeError:
                pass

    async def send_scan_completed(self, scan: ScanRecord) -> bool:
        return await self._post_event(
            self._webhook_url,
            self._event_payload(scan),
            event_label="scan event",
        )

    async def send_provider_event(self, event: ProviderHealthEvent) -> bool:
        return await self._post_event(
            self._provider_webhook_url,
            self._provider_event_payload(event),
            event_label="provider event",
        )

    async def send_security_event(self, event: SecurityEvent) -> bool:
        return await self._post_event(
            self._security_webhook_url,
            self._security_event_payload(event),
            event_label="security event",
        )

    async def send_domain_intel_event(self, event: DomainIntelEvent) -> bool:
        return await self._post_event(
            self._domain_intel_webhook_url,
            self._domain_intel_event_payload(event),
            event_label="domain intel event",
        )

    async def send_discovery_event(self, event: DiscoveryEvent) -> bool:
        return await self._post_event(
            self._discovery_webhook_url,
            self._discovery_event_payload(event),
            event_label="discovery event",
        )

    async def send_vulnerability_event(self, event: VulnerabilityEvent) -> bool:
        return await self._post_event(
            self._vulnerability_webhook_url,
            self._vulnerability_event_payload(event),
            event_label="vulnerability event",
        )

    async def send_repo_scan_event(self, event: RepoScanEvent) -> bool:
        return await self._post_event(
            self._repo_webhook_url,
            self._repo_scan_event_payload(event),
            event_label="repo scan event",
        )

    async def send_dependency_scan_event(
        self, event: DependencyIntelEvent
    ) -> bool:
        return await self._post_event(
            self._dependency_webhook_url,
            self._dependency_event_payload(event),
            event_label="dependency intelligence event",
        )

    async def send_investigation_event(
        self, event: InvestigationEvent
    ) -> bool:
        return await self._post_event(
            self._investigation_webhook_url,
            self._investigation_event_payload(event),
            event_label="investigation event",
        )

    async def send_monitoring_event(self, event: MonitoringEvent) -> bool:
        return await self._post_event(
            self._monitoring_webhook_url,
            self._monitoring_event_payload(event),
            event_label="monitoring event",
            secret_override=self._monitoring_webhook_secret,
        )

    async def _post_event(
        self,
        target_url: str | None,
        payload: dict[str, object],
        *,
        event_label: str,
        secret_override: str | None = None,
    ) -> bool:
        secret = secret_override or self._webhook_secret
        if not target_url or not secret:
            logger.debug(
                "n8n webhook event skipped because configuration is incomplete."
            )
            return False

        try:
            client = self._get_client()
            response = await client.post(
                target_url,
                json=payload,
                headers={"x-delta-secret": secret},
            )
            response.raise_for_status()
        except httpx.TimeoutException:
            logger.warning("n8n webhook request timed out.")
            return False
        except httpx.InvalidURL:
            logger.warning("n8n webhook request skipped because the URL is invalid.")
            return False
        except httpx.HTTPStatusError as exc:
            logger.warning(
                "n8n webhook returned HTTP status %d.",
                exc.response.status_code,
            )
            return False
        except httpx.RequestError as exc:
            logger.warning(
                "n8n webhook request failed (%s).",
                type(exc).__name__,
            )
            return False

        logger.info("n8n webhook accepted a %s.", event_label)
        return True

    @classmethod
    def _monitoring_event_payload(
        cls, event: MonitoringEvent
    ) -> dict[str, object]:
        return {
            "event_type": event.event_type,
            "asset_id": event.asset_id,
            "target": event.target,
            "job_id": event.job_id,
            "execution_status": event.execution_status,
            "changes_count": event.changes_count,
            "detections_count": event.detections_count,
            "alerts_count": event.alerts_count,
            "highest_severity": event.highest_severity,
            "alert_ids": event.alert_ids,
            "investigation_id": event.investigation_id,
            "summary": event.summary,
            "correlation_id": event.correlation_id,
            "occurred_at": event.occurred_at.isoformat(),
        }

    @classmethod
    def _investigation_event_payload(
        cls, event: InvestigationEvent
    ) -> dict[str, object]:
        return {
            "event_type": "investigation_updated",
            "investigation_id": event.investigation_id,
            "title": event.title,
            "status": event.status,
            "priority": event.priority,
            "overall_risk_score": event.overall_risk_score,
            "overall_risk_category": event.overall_risk_category.value,
            "entity_count": event.entity_count,
            "evidence_count": event.evidence_count,
            "correlation_id": event.correlation_id,
            "occurred_at": event.occurred_at.isoformat(),
        }

    @classmethod
    def _dependency_event_payload(
        cls, event: DependencyIntelEvent
    ) -> dict[str, object]:
        return {
            "event_type": "dependency_scan_completed",
            "scan_id": event.scan_id,
            "repository": event.repository,
            "scan_status": event.scan_status,
            "overall_risk_score": event.overall_risk_score,
            "overall_risk_category": event.overall_risk_category.value,
            "dependency_risk_score": event.dependency_risk_score,
            "secret_exposure_score": event.secret_exposure_score,
            "supply_chain_score": event.supply_chain_score,
            "direct_count": event.direct_count,
            "transitive_count": event.transitive_count,
            "vulnerable_count": event.vulnerable_count,
            "kev_match_count": event.kev_match_count,
            "secret_count": event.secret_count,
            "supply_chain_finding_count": event.supply_chain_finding_count,
            "failed_providers": event.failed_providers,
            "correlation_id": event.correlation_id,
            "occurred_at": event.occurred_at.isoformat(),
        }

    @classmethod
    def _repo_scan_event_payload(cls, event: RepoScanEvent) -> dict[str, object]:
        return {
            "event_type": "repo_scan_completed",
            "scan_id": event.scan_id,
            "repository": event.repository,
            "scan_status": event.scan_status,
            "risk_score": event.risk_score,
            "risk_category": event.risk_category.value,
            "finding_count": event.finding_count,
            "secret_count": event.secret_count,
            "dependency_count": event.dependency_count,
            "failed_providers": event.failed_providers,
            "correlation_id": event.correlation_id,
            "occurred_at": event.occurred_at.isoformat(),
        }

    @classmethod
    def _vulnerability_event_payload(
        cls, event: VulnerabilityEvent
    ) -> dict[str, object]:
        return {
            "event_type": "vulnerability_assessment_completed",
            "assessment_id": event.assessment_id,
            "target": event.target,
            "assessment_status": event.assessment_status,
            "finding_count": event.finding_count,
            "kev_match_count": event.kev_match_count,
            "highest_priority_score": event.highest_priority_score,
            "high_priority_cves": event.high_priority_cves,
            "failed_providers": event.failed_providers,
            "correlation_id": event.correlation_id,
            "occurred_at": event.occurred_at.isoformat(),
        }

    @classmethod
    def _discovery_event_payload(
        cls, event: DiscoveryEvent
    ) -> dict[str, object]:
        return {
            "event_type": "discovery_scan_completed",
            "discovery_id": event.discovery_id,
            "submitted_target": event.submitted_target,
            "root_domain": event.root_domain,
            "discovery_status": event.discovery_status,
            "subdomain_count": event.subdomain_count,
            "url_count": event.url_count,
            "endpoint_count": event.endpoint_count,
            "failed_providers": event.failed_providers,
            "correlation_id": event.correlation_id,
            "occurred_at": event.occurred_at.isoformat(),
        }

    @classmethod
    def _domain_intel_event_payload(
        cls, event: DomainIntelEvent
    ) -> dict[str, object]:
        return {
            "event_type": "domain_intel_completed",
            "scan_id": event.scan_id,
            "submitted_target": event.submitted_target,
            "normalized_target": event.normalized_target,
            "target_type": event.target_type,
            "resolved_ips": event.resolved_ips,
            "risk_score": event.risk_score,
            "risk_category": event.risk_category.value,
            "confidence": event.confidence.value,
            "dns_status": event.dns_status,
            "rdap_status": event.rdap_status,
            "tls_status": event.tls_status,
            "missing_or_unavailable": event.missing_or_unavailable,
            "correlation_id": event.correlation_id,
            "occurred_at": event.occurred_at.isoformat(),
        }

    @classmethod
    def _security_event_payload(
        cls, event: SecurityEvent
    ) -> dict[str, object]:
        return {
            "event_type": event.event_type,
            "occurred_at": event.occurred_at.isoformat(),
            "source": event.source,
            "endpoint": event.endpoint,
            "status_code": event.status_code,
            "identity_id": event.identity_id,
            "client_ip_hash": event.client_ip_hash,
            "correlation_id": event.correlation_id,
            "diagnostic_message": event.diagnostic_message,
        }

    @classmethod
    def _provider_event_payload(
        cls, event: ProviderHealthEvent
    ) -> dict[str, object]:
        return {
            "event_type": event.event_type,
            "provider_name": event.provider_name,
            "occurred_at": event.occurred_at.isoformat(),
            "used": event.used,
            "limit": event.limit,
            "remaining": event.remaining,
            "retry_after_seconds": event.retry_after_seconds,
            "correlation_id": event.correlation_id,
            "diagnostic_message": event.diagnostic_message,
        }

    @classmethod
    def _event_payload(cls, scan: ScanRecord) -> dict[str, object]:
        return {
            "scan_id": scan.id,
            "target": scan.target,
            "target_type": scan.target_type,
            "scan_status": scan.scan_status.value,
            "risk_category": scan.risk_category.value,
            "risk_score": scan.risk_score,
            "created_at": scan.created_at.isoformat(),
            "correlation_id": scan.id,
            "provider_summary": cls._provider_summary(scan),
        }

    @classmethod
    def _provider_summary(cls, scan: ScanRecord) -> dict[str, dict[str, object]]:
        summary = {}
        for result in scan.provider_results:
            details: dict[str, object] = {
                "status": result.provider_status.value,
            }
            for field in _PROVIDER_SUMMARY_FIELDS:
                value = getattr(result, field)
                if value is not None:
                    details[field] = value
            summary[result.provider_name] = details
        return summary
