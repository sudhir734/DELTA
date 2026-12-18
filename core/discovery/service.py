import asyncio
import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from uuid import uuid4

from core.discovery.models import (
    DiscoveredAsset,
    DiscoveryCorrelation,
    DiscoveryProviderStatus,
    DiscoveryReport,
    DiscoveryStatus,
    DiscoverySubdomain,
)
from core.discovery.subdomain_collector import (
    PassiveSubdomainCollector,
    is_subdomain_of,
    normalize_discovered_hostname,
    normalize_root_domain,
)
from core.discovery.url_collector import (
    HiddenUrlCollector,
    filter_discovered_by_type,
)
from core.domain_intel.models import DomainIntelReport
from core.models import DiscoveryEvent
from database.connection import DatabaseError
from database.discovery_repository import DiscoveryRepository
from database.intel_repository import IntelRepository
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)


class DiscoveryService:
    """Orchestrates M9 subdomain discovery, bounded web URL/JS extraction, correlation, and persistence."""

    def __init__(
        self,
        *,
        subdomain_collector: PassiveSubdomainCollector,
        url_collector: HiddenUrlCollector,
        discovery_repository: DiscoveryRepository | None = None,
        intel_repository: IntelRepository | None = None,
        n8n_client: N8nClient | None = None,
        enabled: bool = True,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._subdomains = subdomain_collector
        self._urls = url_collector
        self._repo = discovery_repository
        self._intel_repo = intel_repository
        self._n8n_client = n8n_client
        self._enabled = enabled
        self._wall_clock = wall_clock
        self._inflight: dict[
            tuple[str, bool, tuple[str, ...]], asyncio.Future[DiscoveryReport]
        ] = {}

    async def discover(
        self,
        raw_target: str,
        *,
        authorize_subdomains: Sequence[str] = (),
        include_crawl: bool = True,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
    ) -> DiscoveryReport:
        if not self._enabled:
            raise RuntimeError("Discovery module is disabled.")

        root_domain = normalize_root_domain(raw_target)
        authorized_set: list[str] = []
        for candidate in authorize_subdomains:
            norm = normalize_discovered_hostname(candidate)
            if norm and is_subdomain_of(norm, root_domain) and norm not in authorized_set:
                authorized_set.append(norm)
        authorized_key = tuple(sorted(authorized_set))

        flight_key = (root_domain, include_crawl, authorized_key)
        existing = self._inflight.get(flight_key)
        if existing is not None:
            base = await asyncio.shield(existing)
            report = base.model_copy(
                update={
                    "discovery_id": str(uuid4()),
                    "submitted_target": raw_target.strip(),
                    "completed_at": self._wall_clock(),
                }
            )
            await self._persist_and_notify(
                report,
                telegram_user_id=telegram_user_id,
                api_identity=api_identity,
            )
            return report

        loop = asyncio.get_running_loop()
        future: asyncio.Future[DiscoveryReport] = loop.create_future()
        self._inflight[flight_key] = future
        try:
            report = await self._execute_discovery(
                raw_target=raw_target.strip(),
                root_domain=root_domain,
                authorized_subdomains=authorized_set,
                include_crawl=include_crawl,
            )
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc)
                future.exception()
            raise
        else:
            if not future.done():
                future.set_result(report)
            await self._persist_and_notify(
                report,
                telegram_user_id=telegram_user_id,
                api_identity=api_identity,
            )
            return report
        finally:
            if self._inflight.get(flight_key) is future:
                del self._inflight[flight_key]

    async def _execute_discovery(
        self,
        *,
        raw_target: str,
        root_domain: str,
        authorized_subdomains: list[str],
        include_crawl: bool,
    ) -> DiscoveryReport:
        started_at = self._wall_clock()
        discovery_id = str(uuid4())

        m8_seeds, m8_tls_sans = await self._load_m8_context(root_domain)

        # 1. Subdomain collection (isolated)
        try:
            subdomains, sub_statuses, cache_flags = (
                await self._subdomains.collect(
                    root_domain, seed_hostnames=m8_seeds
                )
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "Subdomain collection failed unexpectedly (%s).",
                type(exc).__name__,
            )
            subdomains = []
            sub_statuses = [
                DiscoveryProviderStatus(
                    provider_name="SubdomainCollector",
                    status="UNAVAILABLE",
                    error_message="Subdomain collector encountered an internal error.",
                )
            ]
            cache_flags = {}

        if m8_tls_sans:
            subdomains = _correlate_tls_sans(subdomains, m8_tls_sans)

        ip_by_host: dict[str, str] = {}
        for sub in subdomains:
            ips = sub.resolved_ipv4 + sub.resolved_ipv6
            if ips:
                ip_by_host[sub.hostname] = ips[0]

        # 2. Hidden URL & JS endpoint collection (isolated)
        if include_crawl:
            try:
                discovered_assets, url_statuses, crawl_stats = (
                    await self._urls.collect(
                        root_domain,
                        authorized_subdomains=authorized_subdomains,
                        ip_by_host=ip_by_host,
                    )
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "URL collection failed unexpectedly (%s).",
                    type(exc).__name__,
                )
                discovered_assets = []
                url_statuses = [
                    DiscoveryProviderStatus(
                        provider_name="HiddenUrlCollector",
                        status="UNAVAILABLE",
                        error_message="URL discovery encountered an internal error.",
                    )
                ]
                crawl_stats = {}
        else:
            discovered_assets = []
            url_statuses = [
                DiscoveryProviderStatus(
                    provider_name="HiddenUrlCollector",
                    status="DISABLED",
                    error_message="Web URL/JS crawl disabled for passive-only scan.",
                )
            ]
            crawl_stats = {}

        (
            public_urls,
            api_endpoints,
            javascript_endpoints,
            sitemap_entries,
            interesting_paths,
        ) = filter_discovered_by_type(discovered_assets)

        all_statuses = sub_statuses + url_statuses
        correlations, findings = _build_correlations_and_findings(
            root_domain=root_domain,
            subdomains=subdomains,
            public_urls=public_urls,
            api_endpoints=api_endpoints,
            javascript_endpoints=javascript_endpoints,
            sitemap_entries=sitemap_entries,
            interesting_paths=interesting_paths,
            crawl_stats=crawl_stats,
        )

        subdomain_count = len(subdomains)
        url_count = len(public_urls) + len(sitemap_entries) + len(interesting_paths)
        endpoint_count = len(api_endpoints) + len(javascript_endpoints)
        overall_status = _compute_discovery_status(
            all_statuses,
            has_results=(subdomain_count + url_count + endpoint_count) > 0,
        )

        return DiscoveryReport(
            discovery_id=discovery_id,
            submitted_target=raw_target,
            root_domain=root_domain,
            discovery_status=overall_status,
            authorized_subdomains=authorized_subdomains,
            subdomains=subdomains,
            public_urls=public_urls,
            api_endpoints=api_endpoints,
            javascript_endpoints=javascript_endpoints,
            sitemap_entries=sitemap_entries,
            interesting_paths=interesting_paths,
            correlations=correlations,
            provider_statuses=all_statuses,
            findings=findings,
            subdomain_count=subdomain_count,
            url_count=url_count,
            endpoint_count=endpoint_count,
            from_cache=cache_flags,
            started_at=started_at,
            completed_at=self._wall_clock(),
        )

    async def _load_m8_context(
        self, root_domain: str
    ) -> tuple[dict[str, str], set[str]]:
        if self._intel_repo is None:
            return {}, set()
        try:
            cached_rdap = await asyncio.to_thread(
                self._intel_repo.get_cached, "rdap", "domain", root_domain
            )
            cached_tls = await asyncio.to_thread(
                self._intel_repo.get_cached, "tls", "domain", root_domain
            )
        except DatabaseError:
            return {}, set()

        seeds: dict[str, str] = {}
        tls_sans: set[str] = set()
        if isinstance(cached_rdap, dict):
            for ns in cached_rdap.get("nameservers") or []:
                if isinstance(ns, str):
                    seeds[ns] = "Cached M8 RDAP nameserver"
        if isinstance(cached_tls, dict):
            for san in cached_tls.get("san_names") or []:
                if isinstance(san, str):
                    norm = normalize_discovered_hostname(san)
                    if norm:
                        tls_sans.add(norm)
                        seeds[norm] = "Cached M8 TLS SAN"
        _ = DomainIntelReport  # keep M8 type awareness aligned
        return seeds, tls_sans

    async def _persist_and_notify(
        self,
        report: DiscoveryReport,
        *,
        telegram_user_id: int | None,
        api_identity: str | None,
    ) -> None:
        if self._repo is not None and (
            telegram_user_id is not None or api_identity is not None
        ):
            assets_flat = _flatten_assets_for_db(report)
            try:
                await asyncio.to_thread(
                    self._repo.save_discovery_scan,
                    discovery_id=report.discovery_id,
                    telegram_user_id=telegram_user_id,
                    api_identity=api_identity,
                    submitted_target=report.submitted_target,
                    root_domain=report.root_domain,
                    discovery_status=report.discovery_status,
                    subdomain_count=report.subdomain_count,
                    url_count=report.url_count,
                    endpoint_count=report.endpoint_count,
                    report_payload=report.model_dump(mode="json"),
                    assets=assets_flat,
                    created_at=report.completed_at,
                )
            except DatabaseError as exc:
                logger.error(
                    "Discovery scan persistence failed (%s).",
                    type(exc).__name__,
                )

        if self._n8n_client is not None:
            try:
                await self._n8n_client.send_discovery_event(
                    DiscoveryEvent(
                        discovery_id=report.discovery_id,
                        submitted_target=report.submitted_target,
                        root_domain=report.root_domain,
                        discovery_status=report.discovery_status,
                        subdomain_count=report.subdomain_count,
                        url_count=report.url_count,
                        endpoint_count=report.endpoint_count,
                        failed_providers=[
                            p.provider_name
                            for p in report.provider_statuses
                            if p.status
                            in {"UNAVAILABLE", "TIMEOUT", "RATE_LIMITED", "BLOCKED_SSRF"}
                        ],
                        correlation_id=report.discovery_id,
                        occurred_at=report.completed_at,
                    )
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Discovery n8n webhook failed (%s).", type(exc).__name__
                )


def _correlate_tls_sans(
    subdomains: list[DiscoverySubdomain], tls_sans: set[str]
) -> list[DiscoverySubdomain]:
    return [
        sub.model_copy(update={"tls_correlated": sub.hostname in tls_sans})
        for sub in subdomains
    ]


def _flatten_assets_for_db(report: DiscoveryReport) -> list[dict]:
    rows: list[dict] = []
    for sub in report.subdomains:
        ip_val = (sub.resolved_ipv4 + sub.resolved_ipv6 or [None])[0]
        rows.append(
            {
                "asset_type": "subdomain",
                "value": sub.hostname,
                "hostname": sub.hostname,
                "related_ip": ip_val,
                "source": ",".join(sub.sources) or "discovery",
                "confidence": sub.confidence,
                "http_status": None,
                "evidence": sub.evidence,
                "discovered_at": sub.last_seen or report.completed_at,
            }
        )
    all_urls: list[DiscoveredAsset] = (
        report.public_urls
        + report.sitemap_entries
        + report.interesting_paths
        + report.api_endpoints
        + report.javascript_endpoints
    )
    for asset in all_urls:
        rows.append(
            {
                "asset_type": asset.asset_type,
                "value": asset.value,
                "hostname": asset.hostname,
                "related_ip": asset.related_ip,
                "source": asset.discovery_source,
                "confidence": asset.confidence,
                "http_status": asset.http_status,
                "evidence": asset.evidence,
                "discovered_at": asset.discovered_at,
            }
        )
    return rows


def _build_correlations_and_findings(
    *,
    root_domain: str,
    subdomains: list[DiscoverySubdomain],
    public_urls: list[DiscoveredAsset],
    api_endpoints: list[DiscoveredAsset],
    javascript_endpoints: list[DiscoveredAsset],
    sitemap_entries: list[DiscoveredAsset],
    interesting_paths: list[DiscoveredAsset],
    crawl_stats: dict[str, int],
) -> tuple[list[DiscoveryCorrelation], list[str]]:
    correlations: list[DiscoveryCorrelation] = []
    findings: list[str] = []

    resolved_subs = [s for s in subdomains if s.resolved_ipv4 or s.resolved_ipv6]
    if resolved_subs:
        correlations.append(
            DiscoveryCorrelation(
                relation_type="subdomain_to_ip",
                summary=(
                    f"{len(resolved_subs)} of {len(subdomains)} discovered hostname(s) "
                    f"resolved to public IP addresses for {root_domain}."
                ),
                sources=["DNS-over-HTTPS"],
            )
        )
    tls_matched = [s.hostname for s in subdomains if s.tls_correlated]
    if tls_matched:
        correlations.append(
            DiscoveryCorrelation(
                relation_type="subdomain_to_tls",
                summary=(
                    f"{len(tls_matched)} subdomain(s) matched cached TLS certificate SANs: "
                    + ", ".join(tls_matched[:5])
                ),
                sources=["TLS-Inspector"],
            )
        )
    if public_urls or sitemap_entries or interesting_paths:
        correlations.append(
            DiscoveryCorrelation(
                relation_type="domain_to_urls",
                summary=(
                    f"Observed {len(public_urls)} public URL(s), "
                    f"{len(sitemap_entries)} sitemap entry(ies), and "
                    f"{len(interesting_paths)} interesting path(s) in {root_domain}."
                ),
                sources=["RobotsTxt", "SitemapXml", "HtmlCrawl"],
            )
        )
    if api_endpoints or javascript_endpoints:
        correlations.append(
            DiscoveryCorrelation(
                relation_type="javascript_to_endpoints",
                summary=(
                    f"Extracted {len(api_endpoints)} API endpoint(s) and "
                    f"{len(javascript_endpoints)} JS reference(s) from static script text."
                ),
                sources=["JsEndpointExtractor"],
            )
        )

    findings.append(
        f"Discovered {len(subdomains)} normalized in-scope hostname(s) via passive sources."
    )
    if interesting_paths:
        exposed_docs = [
            p
            for p in interesting_paths
            if p.http_status == 200
            and any(t in p.value.lower() for t in ("/swagger", "/openapi", "/redoc", "/docs"))
        ]
        if exposed_docs:
            findings.append(
                "Public documentation endpoint(s) returned HTTP 200 for analyst review: "
                + ", ".join(d.value for d in exposed_docs[:3])
            )
        else:
            findings.append(
                f"Identified {len(interesting_paths)} notable or disallowed path(s) for review (discovery does not indicate vulnerability)."
            )
    if api_endpoints:
        findings.append(
            f"Identified {len(api_endpoints)} unverified API route pattern(s) in static HTML/JS."
        )
    ignored_ext = crawl_stats.get("external_links_ignored", 0)
    if ignored_ext:
        findings.append(
            f"Rejected {ignored_ext} out-of-scope external link(s) per domain scope policy."
        )
    return correlations, findings


def _compute_discovery_status(
    statuses: list[DiscoveryProviderStatus],
    *,
    has_results: bool,
) -> DiscoveryStatus:
    non_optional = [
        p
        for p in statuses
        if p.status not in {"DISABLED", "NOT_CONFIGURED", "NOT_FOUND"}
    ]
    failed = [
        p
        for p in non_optional
        if p.status in {"UNAVAILABLE", "TIMEOUT", "RATE_LIMITED", "BLOCKED_SSRF"}
    ]
    succeeded = [p for p in non_optional if p.status in {"SUCCESS", "PARTIAL"}]
    if not succeeded and not has_results:
        return "failed"
    if failed:
        return "partial"
    return "completed"


def format_telegram_discovery_report(report: DiscoveryReport) -> str:
    top_subs = ", ".join(s.hostname for s in report.subdomains[:8]) or "None"
    top_findings = (
        "\n".join(f"- {item}" for item in report.findings[:5])
        if report.findings
        else "- No notable findings observed."
    )
    lines = [
        "DELTA — SUBDOMAIN & URL DISCOVERY REPORT",
        f"Discovery ID: {report.discovery_id}",
        f"Root Domain: {report.root_domain}",
        f"Status: {report.discovery_status.upper()}",
        f"Subdomains: {report.subdomain_count}",
        f"Public/Sitemap/Interesting URLs: {report.url_count}",
        f"API/JS Endpoints: {report.endpoint_count}",
        f"Sample Subdomains: {top_subs}",
        "",
        "Key Observations:",
        top_findings,
        "",
        f"Timestamp (UTC): {report.completed_at.isoformat()}",
        f"Report Reference: /discover {report.discovery_id}",
        f"Limitations: {report.limitations}",
    ]
    return "\n".join(lines)
