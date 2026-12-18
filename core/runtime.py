import hashlib
import logging
from dataclasses import dataclass

import httpx

from bot.config import Settings
from bot.virustotal import VirusTotalClient
from core.analyzer import AnalysisService
from core.dependency_intel.registry_client import PackageRegistryClient
from core.dependency_intel.service import DependencyIntelService
from core.discovery.service import DiscoveryService
from core.discovery.subdomain_collector import PassiveSubdomainCollector
from core.discovery.url_collector import HiddenUrlCollector
from core.domain_intel.dns_client import DnsIntelligenceClient
from core.domain_intel.ip_client import IpIntelligenceClient
from core.domain_intel.rdap_client import RdapIntelligenceClient
from core.domain_intel.service import DomainIntelService
from core.domain_intel.tls_client import TlsCertificateClient
from core.monitoring.service import ContinuousMonitoringService
from core.provider_manager import ManagedProvider, ProviderPolicy
from core.quota import ProviderQuotaConfig, ProviderQuotaManager
from core.rate_limiter import SlidingWindowRateLimiter
from core.repo_scanner.github_client import GitHubRepoClient
from core.repo_scanner.reputation import FileHashReputationChecker
from core.repo_scanner.service import RepoScannerService
from core.report_storage import ReportStorage
from core.reporting import ReportingService
from core.unified_intel.connectors import TenantIntelConnector
from core.unified_intel.service import UnifiedInvestigationService
from core.vulnerabilities.providers import (
    CisaKevClient,
    CveOrgClient,
    FirstEpssClient,
    NvdClient,
)
from core.vulnerabilities.service import VulnerabilityService
from database.cache_repository import ProviderCacheRepository
from database.connection import Database, DatabaseError
from database.dependency_repository import DependencyRepository
from database.discovery_repository import DiscoveryRepository
from database.intel_repository import IntelRepository
from database.investigation_repository import InvestigationRepository
from database.monitoring_repository import MonitoringRepository
from database.repo_scanner_repository import RepoScannerRepository
from database.repository import ScanRepository
from database.vulnerability_repository import VulnerabilityRepository
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)


@dataclass
class DeltaRuntime:
    settings: Settings
    database: Database
    scan_repository: ScanRepository | None
    cache_repository: ProviderCacheRepository | None
    n8n_client: N8nClient
    rate_limiter: SlidingWindowRateLimiter
    quota_manager: ProviderQuotaManager
    virustotal_provider: ManagedProvider
    analysis_service: AnalysisService
    reporting_service: ReportingService
    report_storage: ReportStorage
    intel_repository: IntelRepository | None
    domain_intel_service: DomainIntelService
    discovery_repository: DiscoveryRepository | None = None
    discovery_service: DiscoveryService | None = None
    vulnerability_repository: VulnerabilityRepository | None = None
    vulnerability_service: VulnerabilityService | None = None
    repo_scanner_repository: RepoScannerRepository | None = None
    repo_scanner_service: RepoScannerService | None = None
    dependency_repository: DependencyRepository | None = None
    dependency_intel_service: DependencyIntelService | None = None
    investigation_repository: InvestigationRepository | None = None
    unified_investigation_service: UnifiedInvestigationService | None = None
    monitoring_repository: MonitoringRepository | None = None
    monitoring_service: ContinuousMonitoringService | None = None

    async def aclose(self) -> None:
        """Release pooled HTTP clients and database connections cleanly."""
        await self.n8n_client.aclose()
        vt_client = getattr(self.virustotal_provider, "_provider", None)
        if hasattr(vt_client, "aclose"):
            await vt_client.aclose()
        self.database.close()


def build_runtime(
    settings: Settings,
    *,
    vt_transport: httpx.AsyncBaseTransport | None = None,
    n8n_transport: httpx.AsyncBaseTransport | None = None,
    intel_transport: httpx.AsyncBaseTransport | None = None,
    discovery_transport: httpx.AsyncBaseTransport | None = None,
    vuln_transport: httpx.AsyncBaseTransport | None = None,
    repo_transport: httpx.AsyncBaseTransport | None = None,
    deps_transport: httpx.AsyncBaseTransport | None = None,
) -> DeltaRuntime:
    """Assemble shared M1-M12 services for Telegram bot and FastAPI API."""
    n8n_client = N8nClient(
        settings.n8n_webhook_url,
        settings.n8n_webhook_secret,
        provider_webhook_url=settings.n8n_provider_webhook_url,
        security_webhook_url=settings.n8n_security_webhook_url,
        domain_intel_webhook_url=settings.n8n_domain_intel_webhook_url,
        discovery_webhook_url=settings.n8n_discovery_webhook_url,
        vulnerability_webhook_url=settings.n8n_vuln_webhook_url,
        repo_webhook_url=settings.n8n_repo_webhook_url,
        dependency_webhook_url=settings.n8n_deps_webhook_url,
        investigation_webhook_url=settings.n8n_investigation_webhook_url,
        monitoring_webhook_url=settings.n8n_monitoring_webhook_url,
        monitoring_webhook_secret=settings.n8n_monitoring_webhook_secret,
        transport=n8n_transport,
    )

    database = Database(
        settings.database_url or settings.database_path,
        pool_min_size=settings.db_pool_min_size,
        pool_max_size=settings.db_pool_max_size,
    )
    repository = ScanRepository(database)
    cache_repository: ProviderCacheRepository | None = ProviderCacheRepository(
        database
    )
    intel_repository: IntelRepository | None = IntelRepository(database)
    discovery_repository: DiscoveryRepository | None = DiscoveryRepository(
        database
    )
    vulnerability_repository: VulnerabilityRepository | None = VulnerabilityRepository(
        database
    )
    repo_scanner_repository: RepoScannerRepository | None = RepoScannerRepository(
        database
    )
    dependency_repository: DependencyRepository | None = DependencyRepository(
        database
    )
    investigation_repository: InvestigationRepository | None = InvestigationRepository(
        database
    )
    monitoring_repository: MonitoringRepository | None = MonitoringRepository(database)
    try:
        repository.initialize()
    except DatabaseError as exc:
        logger.error(
            "Scan history database is unavailable (%s).",
            type(exc).__name__,
        )
        scan_repository: ScanRepository | None = None
        cache_repository = None
        intel_repository = None
        discovery_repository = None
        vulnerability_repository = None
        repo_scanner_repository = None
        dependency_repository = None
        investigation_repository = None
        monitoring_repository = None
    else:
        scan_repository = repository

    rate_limiter = SlidingWindowRateLimiter(
        settings.max_requests_per_minute,
        window_seconds=60.0,
    )

    quota_configs: dict[str, ProviderQuotaConfig] = {
        VirusTotalClient.provider_name: ProviderQuotaConfig(
            limit=settings.virustotal_quota_limit,
            window_seconds=settings.virustotal_quota_window_seconds,
            warning_ratio=settings.virustotal_quota_warning_ratio,
        )
    }
    if settings.deps_registry_quota_limit is not None:
        for reg_host in (
            "registry_pypi.org",
            "registry_registry.npmjs.org",
            "registry_search.maven.org",
            "registry_proxy.golang.org",
            "registry_crates.io",
            "registry_repo.packagist.org",
            "registry_api.nuget.org",
        ):
            quota_configs[reg_host] = ProviderQuotaConfig(
                limit=settings.deps_registry_quota_limit,
                window_seconds=60.0,
                warning_ratio=0.8,
            )

    quota_manager = ProviderQuotaManager(
        quota_configs,
        event_callback=n8n_client.send_provider_event,
    )

    vt_client = VirusTotalClient(
        settings.virustotal_api_key,
        timeout=settings.virustotal_timeout_seconds,
        transport=vt_transport,
    )
    virustotal_provider = ManagedProvider(
        vt_client,
        policy=ProviderPolicy(
            cache_ttl_seconds=settings.virustotal_cache_ttl_seconds,
            max_concurrency=settings.virustotal_max_concurrency,
            max_retries=settings.virustotal_max_retries,
            retry_base_delay_seconds=settings.virustotal_retry_base_delay_seconds,
            retry_max_delay_seconds=settings.virustotal_retry_max_delay_seconds,
        ),
        quota_manager=quota_manager,
        cache_repository=cache_repository,
        event_callback=n8n_client.send_provider_event,
    )
    analysis_service = AnalysisService([virustotal_provider])
    reporting_service = ReportingService()
    report_storage = ReportStorage(
        settings.reports_dir,
        retention_hours=settings.report_retention_hours,
    )
    dns_client_for_intel = DnsIntelligenceClient(
        settings.dns_resolver_url,
        timeout=settings.dns_lookup_timeout,
        max_records=settings.max_dns_records,
        max_concurrency=settings.domain_intel_max_concurrency,
        transport=intel_transport,
    )
    domain_intel_service = DomainIntelService(
        dns_client=dns_client_for_intel,
        ip_client=IpIntelligenceClient(
            settings.ip_intel_api_url,
            api_key=settings.ip_intel_api_key,
            timeout=settings.ip_intel_timeout,
            max_concurrency=settings.domain_intel_max_concurrency,
            transport=intel_transport,
        ),
        rdap_client=RdapIntelligenceClient(
            settings.rdap_base_url,
            timeout=settings.rdap_timeout,
            max_concurrency=settings.domain_intel_max_concurrency,
            transport=intel_transport,
        ),
        tls_client=TlsCertificateClient(
            timeout=settings.tls_analysis_timeout,
            max_concurrency=settings.domain_intel_max_concurrency,
        ),
        analysis_service=analysis_service,
        intel_repository=intel_repository,
        scan_repository=scan_repository,
        n8n_client=n8n_client,
        cache_ttl_seconds=settings.domain_intel_cache_ttl,
        max_resolved_ips=settings.max_resolved_ips,
        allow_active_tls_default=settings.domain_intel_allow_active_tls,
        enabled=settings.domain_intel_enabled,
    )

    discovery_dns = (
        DnsIntelligenceClient(
            settings.dns_resolver_url,
            timeout=settings.dns_lookup_timeout,
            max_records=settings.max_dns_records,
            max_concurrency=settings.discovery_max_concurrency,
            transport=discovery_transport,
        )
        if discovery_transport is not None
        else dns_client_for_intel
    )
    discovery_service = DiscoveryService(
        subdomain_collector=PassiveSubdomainCollector(
            dns_client=discovery_dns,
            ct_url=settings.discovery_ct_url,
            passive_dns_url=settings.discovery_passive_dns_url,
            passive_dns_api_key=settings.discovery_passive_dns_api_key,
            timeout=settings.discovery_http_timeout,
            max_subdomains=settings.discovery_max_subdomains,
            max_concurrency=settings.discovery_max_concurrency,
            max_response_bytes=settings.discovery_max_response_bytes,
            discovery_repo=discovery_repository,
            cache_ttl_seconds=settings.discovery_cache_ttl,
            transport=discovery_transport,
        ),
        url_collector=HiddenUrlCollector(
            timeout=settings.discovery_http_timeout,
            max_pages=settings.discovery_max_crawl_pages,
            max_depth=settings.discovery_max_crawl_depth,
            max_js_files=settings.discovery_max_js_files,
            max_response_bytes=settings.discovery_max_response_bytes,
            max_concurrency=settings.discovery_max_concurrency,
            crawl_delay_seconds=settings.discovery_crawl_delay_seconds,
            transport=discovery_transport,
        ),
        discovery_repository=discovery_repository,
        intel_repository=intel_repository,
        n8n_client=n8n_client,
        enabled=settings.discovery_enabled,
    )

    vulnerability_service = VulnerabilityService(
        nvd_client=NvdClient(
            settings.nvd_api_url,
            api_key=settings.nvd_api_key,
            timeout=settings.vuln_http_timeout,
            max_concurrency=settings.vuln_max_concurrency,
            cache_ttl_seconds=settings.nvd_cache_ttl,
            vuln_repo=vulnerability_repository,
            transport=vuln_transport,
        ),
        kev_client=CisaKevClient(
            settings.cisa_kev_url,
            timeout=settings.vuln_http_timeout,
            max_response_bytes=settings.vuln_kev_max_response_bytes,
            cache_ttl_seconds=settings.cisa_kev_cache_ttl,
            vuln_repo=vulnerability_repository,
            transport=vuln_transport,
        ),
        epss_client=FirstEpssClient(
            settings.epss_api_url,
            timeout=settings.vuln_http_timeout,
            cache_ttl_seconds=settings.epss_cache_ttl,
            vuln_repo=vulnerability_repository,
            transport=vuln_transport,
        ),
        cve_org_client=CveOrgClient(
            settings.cve_org_api_url,
            timeout=settings.vuln_http_timeout,
            cache_ttl_seconds=settings.cve_org_cache_ttl,
            vuln_repo=vulnerability_repository,
            transport=vuln_transport,
        ),
        vuln_repository=vulnerability_repository,
        intel_repository=intel_repository,
        discovery_repository=discovery_repository,
        n8n_client=n8n_client,
        enabled=settings.vuln_intel_enabled,
        max_results=settings.vuln_max_results,
    )

    github_client = GitHubRepoClient(
        settings.github_api_url,
        token=settings.github_token,
        timeout=settings.repo_http_timeout,
        max_concurrency=settings.repo_max_concurrency,
        transport=repo_transport,
    )
    repo_scanner_service = RepoScannerService(
        github_client=github_client,
        hash_checker=FileHashReputationChecker(
            vt_client=vt_client,
            quota_manager=quota_manager,
            repo_storage=repo_scanner_repository,
            cache_ttl_seconds=settings.repo_hash_cache_ttl,
            max_vt_lookups=settings.repo_max_vt_hash_lookups,
        ),
        repo_storage=repo_scanner_repository,
        n8n_client=n8n_client,
        enabled=settings.repo_scanner_enabled,
        max_files=settings.repo_max_files,
        max_file_bytes=settings.repo_max_file_bytes,
        max_total_bytes=settings.repo_max_total_bytes,
        max_repo_size_kb=settings.repo_max_repo_size_kb,
        max_concurrency=settings.repo_max_concurrency,
    )

    hmac_seed = (
        settings.deps_secret_hmac_key
        or settings.n8n_webhook_secret
        or str(settings.database_path.resolve())
    )
    secret_hmac_key = hashlib.sha256(f"delta-m12:{hmac_seed}".encode()).digest()

    registry_client = PackageRegistryClient(
        quota_manager=quota_manager,
        dependency_repo=dependency_repository,
        timeout=settings.deps_registry_timeout,
        max_response_bytes=settings.deps_registry_max_bytes,
        max_concurrency=settings.deps_registry_max_concurrency,
        cache_ttl_seconds=settings.deps_registry_cache_ttl,
        transport=deps_transport or repo_transport,
    )
    dependency_intel_service = DependencyIntelService(
        github_client=github_client,
        registry_client=registry_client,
        vulnerability_service=vulnerability_service,
        dependency_repository=dependency_repository,
        n8n_client=n8n_client,
        secret_hmac_key=secret_hmac_key,
        enabled=settings.deps_intel_enabled,
        max_graph_depth=settings.deps_max_graph_depth,
        max_nodes=settings.deps_max_nodes,
        max_manifests=settings.deps_max_manifests,
        max_files=settings.repo_max_files,
        max_file_bytes=max(settings.repo_max_file_bytes, 262144),
        max_total_bytes=max(settings.repo_max_total_bytes, 4194304),
        max_repo_size_kb=settings.repo_max_repo_size_kb,
        max_registry_requests=settings.deps_max_registry_requests,
        max_cve_products=settings.deps_max_cve_products,
        max_concurrency=settings.repo_max_concurrency,
    )

    unified_investigation_service = (
        UnifiedInvestigationService(
            investigation_repository=investigation_repository,
            connector=TenantIntelConnector(database),
            domain_intel_service=domain_intel_service,
            discovery_service=discovery_service,
            vulnerability_service=vulnerability_service,
            repo_scanner_service=repo_scanner_service,
            dependency_intel_service=dependency_intel_service,
            n8n_client=n8n_client,
            enabled=settings.investigation_enabled,
            default_max_depth=settings.investigation_max_graph_depth,
            default_max_nodes=settings.investigation_max_graph_nodes,
            default_max_edges=settings.investigation_max_graph_edges,
        )
        if investigation_repository is not None
        else None
    )

    monitoring_service = (
        ContinuousMonitoringService(
            monitoring_repository=monitoring_repository,
            domain_intel_service=domain_intel_service,
            discovery_service=discovery_service,
            vulnerability_service=vulnerability_service,
            repo_scanner_service=repo_scanner_service,
            dependency_intel_service=dependency_intel_service,
            unified_investigation_service=unified_investigation_service,
            n8n_client=n8n_client,
            enabled=settings.monitoring_enabled,
            workers=settings.monitoring_workers,
            max_assets_per_tenant=settings.monitoring_max_assets_per_tenant,
            max_jobs_per_tenant=settings.monitoring_max_jobs_per_tenant,
            max_execution_seconds=settings.monitoring_max_execution_seconds,
            default_interval_hours=settings.monitoring_default_interval_hours,
            max_provider_requests=settings.monitoring_max_provider_requests,
            alert_cooldown_minutes=settings.monitoring_alert_cooldown_minutes,
            max_retries=settings.monitoring_max_retries,
            data_retention_days=settings.monitoring_data_retention_days,
        )
        if monitoring_repository is not None
        else None
    )

    return DeltaRuntime(
        settings=settings,
        database=database,
        scan_repository=scan_repository,
        cache_repository=cache_repository,
        n8n_client=n8n_client,
        rate_limiter=rate_limiter,
        quota_manager=quota_manager,
        virustotal_provider=virustotal_provider,
        analysis_service=analysis_service,
        reporting_service=reporting_service,
        report_storage=report_storage,
        intel_repository=intel_repository,
        domain_intel_service=domain_intel_service,
        discovery_repository=discovery_repository,
        discovery_service=discovery_service,
        vulnerability_repository=vulnerability_repository,
        vulnerability_service=vulnerability_service,
        repo_scanner_repository=repo_scanner_repository,
        repo_scanner_service=repo_scanner_service,
        dependency_repository=dependency_repository,
        dependency_intel_service=dependency_intel_service,
        investigation_repository=investigation_repository,
        unified_investigation_service=unified_investigation_service,
        monitoring_repository=monitoring_repository,
        monitoring_service=monitoring_service,
    )
