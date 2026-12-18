import asyncio
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

from core.analyzer import AnalysisService
from core.domain_intel.correlation import correlate_and_assess
from core.domain_intel.dns_client import DnsIntelligenceClient
from core.domain_intel.ip_client import IpIntelligenceClient
from core.domain_intel.models import (
    DnsIntelligence,
    DomainIntelReport,
    IntelLookupStatus,
    IpIntelligence,
    RdapIntelligence,
    TlsIntelligence,
)
from core.domain_intel.network import (
    classify_ip_type,
    is_restricted_ip,
    validate_intel_target,
)
from core.domain_intel.rdap_client import RdapIntelligenceClient
from core.domain_intel.tls_client import TlsCertificateClient
from core.models import (
    AnalysisResult,
    DomainIntelEvent,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    TargetType,
)
from database.connection import DatabaseError
from database.intel_repository import IntelRepository
from database.models import ScanStatus
from database.repository import ScanRepository
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)


class DomainIntelService:
    """Orchestrates M8 Domain & IP intelligence with caching, coalescing, and persistence."""

    def __init__(
        self,
        *,
        dns_client: DnsIntelligenceClient,
        ip_client: IpIntelligenceClient,
        rdap_client: RdapIntelligenceClient,
        tls_client: TlsCertificateClient,
        analysis_service: AnalysisService,
        intel_repository: IntelRepository | None = None,
        scan_repository: ScanRepository | None = None,
        n8n_client: N8nClient | None = None,
        cache_ttl_seconds: float = 1800.0,
        max_resolved_ips: int = 8,
        allow_active_tls_default: bool = False,
        enabled: bool = True,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._dns = dns_client
        self._ip = ip_client
        self._rdap = rdap_client
        self._tls = tls_client
        self._analysis_service = analysis_service
        self._intel_repo = intel_repository
        self._scan_repo = scan_repository
        self._n8n_client = n8n_client
        self._cache_ttl = cache_ttl_seconds
        self._max_resolved_ips = max_resolved_ips
        self._allow_active_tls_default = allow_active_tls_default
        self._enabled = enabled
        self._wall_clock = wall_clock
        self._inflight: dict[
            tuple[TargetType, str, bool], asyncio.Future[DomainIntelReport]
        ] = {}

    async def analyze(
        self,
        raw_target: str,
        *,
        expected_type: TargetType | None = None,
        authorize_active_tls: bool | None = None,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
    ) -> DomainIntelReport:
        if not self._enabled:
            raise RuntimeError("Domain & IP intelligence module is disabled.")

        detected = validate_intel_target(raw_target)
        target_type: TargetType = detected["type"]  # type: ignore[assignment]
        if expected_type is not None and target_type != expected_type:
            raise ValueError(
                f"Expected a valid {expected_type.upper()} target."
            )

        submitted_target = detected["value"]
        normalized_target = (
            detected.get("domain", submitted_target)
            if target_type in {"domain", "url"}
            else submitted_target
        )
        tls_authorized = (
            self._allow_active_tls_default
            if authorize_active_tls is None
            else authorize_active_tls
        )

        flight_key = (target_type, normalized_target, tls_authorized)
        existing = self._inflight.get(flight_key)
        if existing is not None:
            base_report = await asyncio.shield(existing)
            report = base_report.model_copy(
                update={
                    "scan_id": str(uuid4()),
                    "submitted_target": submitted_target,
                    "scan_timestamp": self._wall_clock(),
                }
            )
            await self._persist_and_notify(
                report,
                target_type=target_type,
                submitted_target=submitted_target,
                telegram_user_id=telegram_user_id,
                api_identity=api_identity,
            )
            return report

        loop = asyncio.get_running_loop()
        future: asyncio.Future[DomainIntelReport] = loop.create_future()
        self._inflight[flight_key] = future
        try:
            report = await self._execute_investigation(
                detected=detected,
                target_type=target_type,
                submitted_target=submitted_target,
                normalized_target=normalized_target,
                tls_authorized=tls_authorized,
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
                target_type=target_type,
                submitted_target=submitted_target,
                telegram_user_id=telegram_user_id,
                api_identity=api_identity,
            )
            return report
        finally:
            if self._inflight.get(flight_key) is future:
                del self._inflight[flight_key]

    async def _execute_investigation(
        self,
        *,
        detected: dict,
        target_type: TargetType,
        submitted_target: str,
        normalized_target: str,
        tls_authorized: bool,
    ) -> DomainIntelReport:
        now = self._wall_clock()
        from_cache: dict[str, bool] = {}

        # 1. DNS lookup (with cache + exception isolation)
        dns, dns_cached = await self._safe_dns(target_type, normalized_target, now)
        from_cache["dns"] = dns_cached

        resolved_ips = list(
            dict.fromkeys(dns.resolved_ipv4 + dns.resolved_ipv6)
        )[: self._max_resolved_ips]
        if target_type == "ip" and normalized_target not in resolved_ips:
            resolved_ips = [normalized_target]

        public_ips = [ip for ip in resolved_ips if not is_restricted_ip(ip)]

        # Build PTR lookup map from DNS records
        ptr_by_ip: dict[str, list[str]] = {}
        for rec in dns.records:
            if rec.record_type == "PTR":
                ptr_by_ip.setdefault(rec.name, []).append(rec.value)

        # 2. Fan out RDAP, IP enrichment, authorized TLS, and Threat Intel independently
        rdap_task = (
            self._safe_rdap(normalized_target, now)
            if target_type != "ip"
            else _const_rdap(
                RdapIntelligence(
                    status=IntelLookupStatus.UNSUPPORTED,
                    domain=None,
                    retrieved_at=now,
                    error_message="Domain RDAP skipped for IP target.",
                )
            )
        )
        ip_tasks = [
            self._safe_ip(
                ip_addr,
                reverse_dns=ptr_by_ip.get(_reverse_key(ip_addr), []),
                now=now,
            )
            for ip_addr in resolved_ips
        ]
        tls_task = (
            self._safe_tls(
                normalized_target,
                public_ips,
                authorized=tls_authorized,
                now=now,
            )
            if target_type != "ip"
            else _const_tls(
                TlsIntelligence(
                    status=IntelLookupStatus.UNSUPPORTED,
                    authorized=tls_authorized,
                    retrieved_at=now,
                    error_message="TLS certificate inspection applies to domain/URL targets.",
                )
            )
        )
        threat_task = self._safe_threat_analysis(
            detected,
            target_type=target_type,
            threat_target=submitted_target,
            now=now,
        )

        rdap_res, tls_res, threat_pair, *ip_results = await asyncio.gather(
            rdap_task,
            tls_task,
            threat_task,
            *ip_tasks,
        )
        threat_scan_id, threat_results = threat_pair

        rdap, rdap_cached = rdap_res
        tls, tls_cached = tls_res
        from_cache["rdap"] = rdap_cached
        from_cache["tls"] = tls_cached

        ip_intel_list: list[IpIntelligence] = []
        any_ip_cached = False
        for ip_item, ip_cached in ip_results:
            ip_intel_list.append(ip_item)
            any_ip_cached = any_ip_cached or ip_cached
        from_cache["ip_intel"] = any_ip_cached

        expected_sources = [r.provider_name for r in threat_results] or [
            "VirusTotal"
        ]

        (
            correlations,
            findings,
            assessment,
            evidence_sources,
            missing_unavailable,
            recommended,
        ) = correlate_and_assess(
            target_type=target_type,
            normalized_target=normalized_target,
            dns=dns,
            ip_intel=ip_intel_list,
            rdap=rdap,
            tls=tls,
            threat_results=threat_results,
            expected_threat_sources=expected_sources,
            now=now,
        )

        report = DomainIntelReport(
            scan_id=threat_scan_id,
            submitted_target=submitted_target,
            normalized_target=normalized_target,
            target_type=target_type,
            resolved_ips=resolved_ips,
            dns=dns,
            ip_intelligence=ip_intel_list,
            rdap=rdap,
            tls=tls,
            correlations=correlations,
            threat_intelligence=threat_results,
            risk_score=assessment.risk_score,
            risk_category=assessment.category,
            confidence=assessment.confidence,
            findings=findings,
            risk_explanation=" ".join(assessment.reasons),
            evidence_and_sources=evidence_sources,
            missing_or_unavailable=missing_unavailable,
            recommended_actions=recommended,
            scan_timestamp=now,
            from_cache=from_cache,
        )
        computed_status = _compute_m8_scan_status(report)
        return report.model_copy(update={"scan_status": computed_status.value})

    async def _safe_dns(
        self, target_type: TargetType, target: str, now: datetime
    ) -> tuple[DnsIntelligence, bool]:
        try:
            return await self._cached_dns(target_type, target, now)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate provider failure
            logger.error(
                "DNS intelligence task failed unexpectedly (%s).",
                type(exc).__name__,
            )
            return (
                DnsIntelligence(
                    status=IntelLookupStatus.UNAVAILABLE,
                    source="DNS-over-HTTPS",
                    retrieved_at=now,
                    error_message="DNS intelligence service encountered an internal error.",
                ),
                False,
            )

    async def _safe_rdap(
        self, domain: str, now: datetime
    ) -> tuple[RdapIntelligence, bool]:
        try:
            return await self._cached_rdap(domain, now)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate provider failure
            logger.error(
                "RDAP intelligence task failed unexpectedly (%s).",
                type(exc).__name__,
            )
            return (
                RdapIntelligence(
                    status=IntelLookupStatus.UNAVAILABLE,
                    domain=domain,
                    rdap_source="RDAP",
                    retrieved_at=now,
                    error_message="RDAP service encountered an internal error.",
                ),
                False,
            )

    async def _safe_ip(
        self, ip_address: str, *, reverse_dns: list[str], now: datetime
    ) -> tuple[IpIntelligence, bool]:
        try:
            return await self._cached_ip(
                ip_address, reverse_dns=reverse_dns, now=now
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate provider failure
            logger.error(
                "IP intelligence task failed unexpectedly (%s).",
                type(exc).__name__,
            )
            version = 6 if ":" in ip_address else 4
            try:
                ip_type = classify_ip_type(ip_address)
            except ValueError:
                ip_type = "public"
            return (
                IpIntelligence(
                    ip_address=ip_address,
                    ip_version=version,  # type: ignore[arg-type]
                    ip_type=ip_type,
                    reverse_dns=reverse_dns,
                    status=IntelLookupStatus.UNAVAILABLE,
                    source="IP-Intel",
                    retrieved_at=now,
                    error_message="IP enrichment service encountered an internal error.",
                ),
                False,
            )

    async def _safe_tls(
        self,
        hostname: str,
        public_ips: list[str],
        *,
        authorized: bool,
        now: datetime,
    ) -> tuple[TlsIntelligence, bool]:
        try:
            return await self._cached_tls(
                hostname, public_ips, authorized=authorized, now=now
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate provider failure
            logger.error(
                "TLS certificate task failed unexpectedly (%s).",
                type(exc).__name__,
            )
            return (
                TlsIntelligence(
                    status=IntelLookupStatus.UNAVAILABLE,
                    authorized=authorized,
                    host=hostname,
                    retrieved_at=now,
                    error_message="TLS inspection service encountered an internal error.",
                ),
                False,
            )

    async def _safe_threat_analysis(
        self,
        detected: dict,
        *,
        target_type: TargetType,
        threat_target: str,
        now: datetime,
    ) -> tuple[str, list[ProviderResult]]:
        _ = now
        try:
            response = await self._analysis_service.analyze(detected)  # type: ignore[arg-type]
            return (
                response.analysis.scan_id,
                list(response.analysis.provider_results),
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate provider failure
            logger.error(
                "Threat intelligence task failed unexpectedly (%s).",
                type(exc).__name__,
            )
            return (
                str(uuid4()),
                [
                    ProviderResult(
                        provider_name="VirusTotal",
                        target=threat_target,
                        target_type=target_type,
                        provider_status=ProviderStatus.ERROR,
                        error_message="Threat intelligence service failed unexpectedly.",
                    )
                ],
            )

    async def _cached_dns(
        self, target_type: TargetType, target: str, now: datetime
    ) -> tuple[DnsIntelligence, bool]:
        key_type: TargetType = "ip" if target_type == "ip" else "domain"
        cached = await self._read_cache("dns", key_type, target, now)
        if cached is not None:
            try:
                return DnsIntelligence(**cached), True
            except ValueError:
                pass
        result = await self._dns.lookup(target_type, target)
        if result.status in {
            IntelLookupStatus.SUCCESS,
            IntelLookupStatus.PARTIAL,
            IntelLookupStatus.NO_RECORD,
        }:
            await self._write_cache(
                "dns", key_type, target, result.model_dump(mode="json"), now
            )
        return result, False

    async def _cached_rdap(
        self, domain: str, now: datetime
    ) -> tuple[RdapIntelligence, bool]:
        cached = await self._read_cache("rdap", "domain", domain, now)
        if cached is not None:
            try:
                return RdapIntelligence(**cached), True
            except ValueError:
                pass
        result = await self._rdap.lookup_domain(domain)
        if result.status in {
            IntelLookupStatus.SUCCESS,
            IntelLookupStatus.NOT_FOUND,
        }:
            await self._write_cache(
                "rdap", "domain", domain, result.model_dump(mode="json"), now
            )
        return result, False

    async def _cached_ip(
        self, ip_address: str, *, reverse_dns: list[str], now: datetime
    ) -> tuple[IpIntelligence, bool]:
        cached = await self._read_cache("ip_intel", "ip", ip_address, now)
        if cached is not None:
            try:
                item = IpIntelligence(**cached)
                if reverse_dns and not item.reverse_dns:
                    item = item.model_copy(update={"reverse_dns": reverse_dns})
                return item, True
            except ValueError:
                pass
        result = await self._ip.lookup_ip(ip_address, reverse_dns=reverse_dns)
        if result.status in {
            IntelLookupStatus.SUCCESS,
            IntelLookupStatus.NOT_FOUND,
        }:
            await self._write_cache(
                "ip_intel", "ip", ip_address, result.model_dump(mode="json"), now
            )
        return result, False

    async def _cached_tls(
        self,
        hostname: str,
        public_ips: list[str],
        *,
        authorized: bool,
        now: datetime,
    ) -> tuple[TlsIntelligence, bool]:
        if not authorized:
            return (
                await self._tls.inspect(
                    hostname, public_ips, authorized=False
                ),
                False,
            )
        cached = await self._read_cache("tls", "domain", hostname, now)
        if cached is not None:
            try:
                return TlsIntelligence(**cached), True
            except ValueError:
                pass
        result = await self._tls.inspect(
            hostname, public_ips, authorized=True
        )
        if result.status == IntelLookupStatus.SUCCESS:
            await self._write_cache(
                "tls", "domain", hostname, result.model_dump(mode="json"), now
            )
        return result, False

    async def _read_cache(
        self,
        provider_name: str,
        target_type: TargetType,
        target: str,
        now: datetime,
    ) -> dict | None:
        if self._intel_repo is None or self._cache_ttl <= 0:
            return None
        try:
            return await asyncio.to_thread(
                self._intel_repo.get_cached,
                provider_name,
                target_type,
                target,
                now=now,
            )
        except DatabaseError as exc:
            logger.warning(
                "Intel cache read failed (%s).", type(exc).__name__
            )
            return None

    async def _write_cache(
        self,
        provider_name: str,
        target_type: TargetType,
        target: str,
        payload: dict,
        now: datetime,
    ) -> None:
        if self._intel_repo is None or self._cache_ttl <= 0:
            return
        try:
            await asyncio.to_thread(
                self._intel_repo.set_cached,
                provider_name,
                target_type,
                target,
                payload,
                ttl_seconds=self._cache_ttl,
                now=now,
            )
        except DatabaseError as exc:
            logger.warning(
                "Intel cache write failed (%s).", type(exc).__name__
            )

    async def _persist_and_notify(
        self,
        report: DomainIntelReport,
        *,
        target_type: TargetType,
        submitted_target: str,
        telegram_user_id: int | None,
        api_identity: str | None,
    ) -> None:
        analysis = AnalysisResult(
            scan_id=report.scan_id,
            scan_time=report.scan_timestamp,
            target=submitted_target,
            target_type=target_type,
            provider_results=report.threat_intelligence,
            assessment=RiskAssessment(
                risk_score=report.risk_score,
                category=report.risk_category,
                confidence=report.confidence,
                reasons=[report.risk_explanation] if report.risk_explanation else [],
                evidence_summary="; ".join(report.evidence_and_sources)
                or "No intelligence sources available.",
                missing_sources=report.missing_or_unavailable,
            ),
        )
        saved_scan = None
        m8_scan_status = _compute_m8_scan_status(report)
        if self._scan_repo is not None:
            try:
                if telegram_user_id is not None:
                    saved_scan = await asyncio.to_thread(
                        self._scan_repo.save_scan,
                        telegram_user_id,
                        analysis,
                        scan_status=m8_scan_status,
                    )
                elif api_identity is not None:
                    saved_scan = await asyncio.to_thread(
                        self._scan_repo.save_api_scan,
                        api_identity,
                        analysis,
                        scan_status=m8_scan_status,
                    )
            except DatabaseError as exc:
                logger.error(
                    "Intel scan persistence failed (%s).",
                    type(exc).__name__,
                )

        if saved_scan is not None and self._intel_repo is not None:
            try:
                await asyncio.to_thread(
                    self._intel_repo.save_intel_report,
                    scan_id=report.scan_id,
                    normalized_target=report.normalized_target,
                    payload=report.model_dump(mode="json"),
                    created_at=report.scan_timestamp,
                )
            except DatabaseError as exc:
                logger.error(
                    "Domain intel report persistence failed (%s).",
                    type(exc).__name__,
                )

        if self._n8n_client is not None:
            try:
                if saved_scan is not None:
                    await self._n8n_client.send_scan_completed(saved_scan)
                await self._n8n_client.send_domain_intel_event(
                    DomainIntelEvent(
                        scan_id=report.scan_id,
                        submitted_target=report.submitted_target,
                        normalized_target=report.normalized_target,
                        target_type=report.target_type,
                        resolved_ips=report.resolved_ips,
                        risk_score=report.risk_score,
                        risk_category=report.risk_category,
                        confidence=report.confidence,
                        dns_status=report.dns.status.value,
                        rdap_status=report.rdap.status.value,
                        tls_status=report.tls.status.value,
                        missing_or_unavailable=report.missing_or_unavailable,
                        correlation_id=report.scan_id,
                        occurred_at=report.scan_timestamp,
                    )
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - webhooks must never break scans
                logger.warning(
                    "Domain intel webhook dispatch failed (%s).",
                    type(exc).__name__,
                )


def format_telegram_intel_report(report: DomainIntelReport) -> str:
    score = (
        f"{report.risk_score}/100"
        if report.risk_score is not None
        else "Unavailable"
    )
    ips = ", ".join(report.resolved_ips) if report.resolved_ips else "None"
    asns = sorted(
        {
            " ".join(p for p in (ip.asn, ip.as_org or ip.isp_org) if p)
            for ip in report.ip_intelligence
            if ip.asn or ip.as_org or ip.isp_org
        }
    )
    asn_text = ", ".join(asns) if asns else "Unavailable"

    dns_counts: dict[str, int] = {}
    for rec in report.dns.records:
        dns_counts[rec.record_type] = dns_counts.get(rec.record_type, 0) + 1
    dns_summary = (
        ", ".join(f"{k}:{v}" for k, v in sorted(dns_counts.items()))
        if dns_counts
        else f"{report.dns.status.value}"
    )

    rdap_summary = (
        f"Registrar={report.rdap.registrar or 'Unavailable'}"
        + (
            f", Expires={report.rdap.expiration_date.date().isoformat()}"
            if report.rdap.expiration_date
            else ""
        )
        if report.rdap.status == IntelLookupStatus.SUCCESS
        else report.rdap.status.value
    )
    tls_summary = (
        f"{report.tls.status.value} "
        f"(verified={report.tls.verified}, expired={report.tls.expired}, "
        f"mismatch={report.tls.hostname_mismatch})"
        if report.tls.authorized
        else report.tls.status.value
    )
    threat_lines = [
        f"{t.provider_name}: {t.provider_status.value}"
        + (
            f" (malicious={t.malicious}, suspicious={t.suspicious})"
            if t.malicious is not None
            else ""
        )
        for t in report.threat_intelligence
    ]

    lines = [
        "DELTA — DOMAIN & IP INTELLIGENCE REPORT",
        f"Scan ID: {report.scan_id}",
        f"Target: {report.submitted_target} ({report.target_type.upper()})",
        f"Normalized: {report.normalized_target}",
        f"Resolved IPs: {ips}",
        f"ASN / Org: {asn_text}",
        f"DNS Summary: {dns_summary}",
        f"RDAP: {rdap_summary}",
        f"TLS Status: {tls_summary}",
        f"Threat Intel: {'; '.join(threat_lines) if threat_lines else 'Unavailable'}",
        f"Risk: {report.risk_category.value} ({score}) · Confidence: {report.confidence.value}",
        f"Timestamp (UTC): {report.scan_timestamp.isoformat()}",
        "",
        f"Report Reference: /report {report.scan_id}",
        f"Limitations: {report.limitations}",
    ]
    return "\n".join(lines)


def _compute_m8_scan_status(report: DomainIntelReport) -> ScanStatus:
    """Derive M8 scan completion status across DNS, RDAP, IP, TLS, and threat intel."""
    succeeded = 0
    partial = 0
    failed = 0

    if report.dns.status not in {
        IntelLookupStatus.DISABLED,
        IntelLookupStatus.UNSUPPORTED,
    }:
        if report.dns.status in {
            IntelLookupStatus.SUCCESS,
            IntelLookupStatus.NO_RECORD,
        }:
            succeeded += 1
        elif report.dns.status == IntelLookupStatus.PARTIAL:
            partial += 1
        else:
            failed += 1

    if report.target_type != "ip" and report.rdap.status not in {
        IntelLookupStatus.DISABLED,
        IntelLookupStatus.UNSUPPORTED,
    }:
        if report.rdap.status in {
            IntelLookupStatus.SUCCESS,
            IntelLookupStatus.NOT_FOUND,
        }:
            succeeded += 1
        else:
            failed += 1

    for ip_item in report.ip_intelligence:
        if ip_item.status in {
            IntelLookupStatus.SUCCESS,
            IntelLookupStatus.NOT_FOUND,
        }:
            succeeded += 1
        else:
            failed += 1

    if (
        report.target_type != "ip"
        and report.tls.authorized
        and report.tls.status
        not in {
            IntelLookupStatus.NOT_AUTHORIZED,
            IntelLookupStatus.DISABLED,
            IntelLookupStatus.UNSUPPORTED,
        }
    ):
        if report.tls.status == IntelLookupStatus.SUCCESS:
            succeeded += 1
        elif report.tls.status == IntelLookupStatus.PARTIAL:
            partial += 1
        else:
            failed += 1

    for res in report.threat_intelligence:
        if res.provider_status == ProviderStatus.NOT_CONFIGURED:
            continue
        if res.provider_status in {
            ProviderStatus.SUCCESS,
            ProviderStatus.NOT_FOUND,
        }:
            succeeded += 1
        else:
            failed += 1

    if succeeded == 0 and partial == 0:
        return ScanStatus.FAILED
    if failed == 0 and partial == 0:
        return ScanStatus.COMPLETED
    return ScanStatus.PARTIAL


async def _const_rdap(value: RdapIntelligence) -> tuple[RdapIntelligence, bool]:
    return value, False


async def _const_tls(value: TlsIntelligence) -> tuple[TlsIntelligence, bool]:
    return value, False


def _reverse_key(ip_address: str) -> str:
    import ipaddress

    try:
        return ipaddress.ip_address(ip_address).reverse_pointer
    except ValueError:
        return ip_address
