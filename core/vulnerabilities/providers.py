import asyncio
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from core.domain_intel.network import (
    HostnameValidator,
    resolve_host_ips_safely,
    safe_http_get_json,
)
from core.vulnerabilities.models import (
    AffectedRange,
    CveRecord,
    CvssMetrics,
    CvssSeverity,
    EpssMetrics,
    KevEntry,
    VulnerabilityProviderStatus,
    normalize_cve_id,
)
from database.vulnerability_repository import VulnerabilityRepository

logger = logging.getLogger(__name__)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SEVERITY_VALUES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}


def _clean_text(raw: Any, *, max_len: int = 2000) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw).strip()
    return cleaned[:max_len] if cleaned else None


def _safe_ref_url(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    text = _CONTROL_CHARS_RE.sub("", raw).strip()
    if not text or len(text) > 1024:
        return None
    try:
        parsed = urlsplit(text)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return None
    return text


def _parse_iso_dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _norm_severity(
    raw: Any, score: float | None = None, *, version_label: str = "3.1"
) -> CvssSeverity:
    if isinstance(raw, str):
        upper = raw.strip().upper()
        if upper in _SEVERITY_VALUES:
            return upper  # type: ignore[return-value]
    if score is not None:
        if version_label == "2.0":
            if score >= 7.0:
                return "HIGH"
            if score >= 4.0:
                return "MEDIUM"
            return "LOW"
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score > 0.0:
            return "LOW"
        return "NONE"
    return "UNKNOWN"


def _parse_cpe_components(criteria: str) -> tuple[str | None, str | None, str | None]:
    parts = criteria.split(":")
    if len(parts) < 6 or not criteria.startswith("cpe:2.3:"):
        return None, None, None
    vendor = None if parts[3] in {"*", "-", ""} else parts[3].lower()
    product = None if parts[4] in {"*", "-", ""} else parts[4].lower()
    version = None if parts[5] in {"*", "-", ""} else parts[5]
    return vendor, product, version


def parse_nvd_cve_item(item: Mapping[str, Any], *, retrieved_at: datetime) -> CveRecord | None:
    """Normalize a single NIST NVD v2.0 `vulnerabilities[].cve` entry."""
    cve_obj = item.get("cve") if isinstance(item.get("cve"), Mapping) else item
    if not isinstance(cve_obj, Mapping):
        return None
    raw_id = cve_obj.get("id")
    if not isinstance(raw_id, str):
        return None
    try:
        cve_id = normalize_cve_id(raw_id)
    except ValueError:
        return None

    description = None
    descriptions = cve_obj.get("descriptions")
    if isinstance(descriptions, list):
        for d in descriptions:
            if isinstance(d, Mapping) and d.get("lang") == "en":
                description = _clean_text(d.get("value"), max_len=2000)
                if description:
                    break
        if description is None:
            for d in descriptions:
                if isinstance(d, Mapping):
                    description = _clean_text(d.get("value"), max_len=2000)
                    if description:
                        break

    cvss = _parse_nvd_cvss(cve_obj.get("metrics"))
    cwes: list[str] = []
    for weak in cve_obj.get("weaknesses") or []:
        if not isinstance(weak, Mapping):
            continue
        for desc in weak.get("description") or []:
            if isinstance(desc, Mapping):
                val = _clean_text(desc.get("value"), max_len=64)
                if val and val.upper().startswith("CWE-") and val.upper() not in cwes:
                    cwes.append(val.upper())

    references: list[str] = []
    remediation_refs: list[str] = []
    for ref in cve_obj.get("references") or []:
        if not isinstance(ref, Mapping):
            continue
        url = _safe_ref_url(ref.get("url"))
        if not url:
            continue
        if url not in references and len(references) < 25:
            references.append(url)
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if any(t in {"patch", "vendor advisory", "mitigation"} for t in tags) and (
            url not in remediation_refs
        ):
            remediation_refs.append(url)

    ranges, vendors, products = _parse_nvd_configurations(cve_obj.get("configurations"))
    remediation = (
        "Vendor advisory / patch references: " + ", ".join(remediation_refs[:4])
        if remediation_refs
        else None
    )

    return CveRecord(
        cve_id=cve_id,
        description=description,
        affected_vendors=vendors,
        affected_products=products,
        affected_ranges=ranges,
        cvss=cvss,
        cwes=cwes,
        references=references,
        remediation=remediation,
        published_at=_parse_iso_dt(cve_obj.get("published")),
        last_modified_at=_parse_iso_dt(cve_obj.get("lastModified")),
        sources=["NVD"],
        retrieved_at=retrieved_at,
    )


def _parse_nvd_cvss(metrics: Any) -> CvssMetrics:
    if not isinstance(metrics, Mapping):
        return CvssMetrics()
    for key, version_label in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        primary = next(
            (e for e in entries if isinstance(e, Mapping) and e.get("type") == "Primary"),
            entries[0],
        )
        if not isinstance(primary, Mapping):
            continue
        data = primary.get("cvssData")
        if not isinstance(data, Mapping):
            continue
        raw_score = data.get("baseScore")
        score = (
            float(raw_score)
            if isinstance(raw_score, (int, float))
            and not isinstance(raw_score, bool)
            and 0.0 <= float(raw_score) <= 10.0
            else None
        )
        severity = _norm_severity(
            data.get("baseSeverity") or primary.get("baseSeverity"),
            score,
            version_label=version_label,
        )
        return CvssMetrics(
            version=str(data.get("version") or version_label),
            score=score,
            severity=severity,
            vector_string=_clean_text(data.get("vectorString"), max_len=128),
            attack_vector=_clean_text(data.get("attackVector") or data.get("accessVector"), max_len=32),
            attack_complexity=_clean_text(data.get("attackComplexity") or data.get("accessComplexity"), max_len=32),
            privileges_required=_clean_text(data.get("privilegesRequired"), max_len=32),
            user_interaction=_clean_text(data.get("userInteraction"), max_len=32),
            confidentiality_impact=_clean_text(data.get("confidentialityImpact"), max_len=32),
            integrity_impact=_clean_text(data.get("integrityImpact"), max_len=32),
            availability_impact=_clean_text(data.get("availabilityImpact"), max_len=32),
            source="NVD",
        )
    return CvssMetrics()


def _parse_nvd_configurations(
    configs: Any,
) -> tuple[list[AffectedRange], list[str], list[str]]:
    ranges: list[AffectedRange] = []
    vendors: list[str] = []
    products: list[str] = []
    if not isinstance(configs, list):
        return ranges, vendors, products

    for cfg in configs:
        if not isinstance(cfg, Mapping):
            continue
        for node in cfg.get("nodes") or []:
            if not isinstance(node, Mapping):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, Mapping):
                    continue
                if match.get("vulnerable") is False:
                    continue
                criteria = str(match.get("criteria") or "")
                vendor, product, exact_ver = _parse_cpe_components(criteria)
                if vendor and vendor not in vendors:
                    vendors.append(vendor)
                if product and product not in products:
                    products.append(product)
                if len(ranges) < 100:
                    ranges.append(
                        AffectedRange(
                            vendor=vendor,
                            product=product,
                            exact_version=exact_ver,
                            version_start_including=_clean_text(
                                match.get("versionStartIncluding"), max_len=64
                            ),
                            version_start_excluding=_clean_text(
                                match.get("versionStartExcluding"), max_len=64
                            ),
                            version_end_including=_clean_text(
                                match.get("versionEndIncluding"), max_len=64
                            ),
                            version_end_excluding=_clean_text(
                                match.get("versionEndExcluding"), max_len=64
                            ),
                            cpe_criteria=_clean_text(criteria, max_len=256),
                        )
                    )
    return ranges, vendors, products


def parse_cve_org_record(payload: Any, *, retrieved_at: datetime) -> CveRecord | None:
    """Normalize a CVE Program Services (cveawg.mitre.org) v5 CVE JSON object."""
    if not isinstance(payload, Mapping):
        return None
    meta = payload.get("cveMetadata")
    if not isinstance(meta, Mapping):
        return None
    raw_id = meta.get("cveId")
    if not isinstance(raw_id, str):
        return None
    try:
        cve_id = normalize_cve_id(raw_id)
    except ValueError:
        return None

    cna = (
        payload.get("containers", {}).get("cna", {})
        if isinstance(payload.get("containers"), Mapping)
        else {}
    )
    if not isinstance(cna, Mapping):
        cna = {}

    description = None
    for desc in cna.get("descriptions") or []:
        if isinstance(desc, Mapping) and str(desc.get("lang", "")).startswith("en"):
            description = _clean_text(desc.get("value"), max_len=2000)
            if description:
                break

    vendors: list[str] = []
    products: list[str] = []
    ranges: list[AffectedRange] = []
    for aff in cna.get("affected") or []:
        if not isinstance(aff, Mapping):
            continue
        vendor = _clean_text(aff.get("vendor"), max_len=128)
        product = _clean_text(aff.get("product"), max_len=128)
        v_low = vendor.lower() if vendor and vendor.lower() != "n/a" else None
        p_low = product.lower() if product and product.lower() != "n/a" else None
        if v_low and v_low not in vendors:
            vendors.append(v_low)
        if p_low and p_low not in products:
            products.append(p_low)
        for ver in aff.get("versions") or []:
            if not isinstance(ver, Mapping) or len(ranges) >= 100:
                continue
            status = str(ver.get("status") or "").lower()
            if status and status != "affected":
                continue
            raw_ver = _clean_text(ver.get("version"), max_len=64)
            less_than = _clean_text(ver.get("lessThan"), max_len=64)
            less_eq = _clean_text(ver.get("lessThanOrEqual"), max_len=64)
            ranges.append(
                AffectedRange(
                    vendor=v_low,
                    product=p_low,
                    exact_version=raw_ver
                    if raw_ver and raw_ver not in {"*", "0", "unspecified"} and not (less_than or less_eq)
                    else None,
                    version_start_including=raw_ver
                    if raw_ver and raw_ver not in {"*", "unspecified"} and (less_than or less_eq)
                    else None,
                    version_end_excluding=less_than,
                    version_end_including=less_eq,
                    raw_version_text=raw_ver,
                )
            )

    references: list[str] = []
    for ref in cna.get("references") or []:
        if isinstance(ref, Mapping):
            url = _safe_ref_url(ref.get("url"))
            if url and url not in references and len(references) < 25:
                references.append(url)

    cwes: list[str] = []
    for pt in cna.get("problemTypes") or []:
        if not isinstance(pt, Mapping):
            continue
        for d in pt.get("descriptions") or []:
            if isinstance(d, Mapping):
                cwe_id = _clean_text(d.get("cweId"), max_len=32)
                if cwe_id and cwe_id.upper().startswith("CWE-") and cwe_id.upper() not in cwes:
                    cwes.append(cwe_id.upper())

    cvss = _parse_cve_org_cvss(payload.get("containers"))

    return CveRecord(
        cve_id=cve_id,
        description=description,
        affected_vendors=vendors,
        affected_products=products,
        affected_ranges=ranges,
        cvss=cvss,
        cwes=cwes,
        references=references,
        published_at=_parse_iso_dt(meta.get("datePublished")),
        last_modified_at=_parse_iso_dt(meta.get("dateUpdated")),
        sources=["CVE.org"],
        retrieved_at=retrieved_at,
    )


def _parse_cve_org_cvss(containers: Any) -> CvssMetrics:
    if not isinstance(containers, Mapping):
        return CvssMetrics()
    candidate_blocks: list[Any] = []
    cna = containers.get("cna")
    if isinstance(cna, Mapping) and isinstance(cna.get("metrics"), list):
        candidate_blocks.extend(cna["metrics"])
    adp_list = containers.get("adp")
    if isinstance(adp_list, list):
        for adp in adp_list:
            if isinstance(adp, Mapping) and isinstance(adp.get("metrics"), list):
                candidate_blocks.extend(adp["metrics"])

    for key, version_label in (
        ("cvssV4_0", "4.0"),
        ("cvssV3_1", "3.1"),
        ("cvssV3_0", "3.0"),
        ("cvssV2_0", "2.0"),
    ):
        for block in candidate_blocks:
            if not isinstance(block, Mapping):
                continue
            data = block.get(key)
            if not isinstance(data, Mapping):
                continue
            raw_score = data.get("baseScore")
            score = (
                float(raw_score)
                if isinstance(raw_score, (int, float))
                and not isinstance(raw_score, bool)
                and 0.0 <= float(raw_score) <= 10.0
                else None
            )
            severity = _norm_severity(
                data.get("baseSeverity"), score, version_label=version_label
            )
            return CvssMetrics(
                version=str(data.get("version") or version_label),
                score=score,
                severity=severity,
                vector_string=_clean_text(data.get("vectorString"), max_len=128),
                attack_vector=_clean_text(data.get("attackVector"), max_len=32),
                attack_complexity=_clean_text(data.get("attackComplexity"), max_len=32),
                privileges_required=_clean_text(data.get("privilegesRequired"), max_len=32),
                user_interaction=_clean_text(data.get("userInteraction"), max_len=32),
                confidentiality_impact=_clean_text(data.get("confidentialityImpact"), max_len=32),
                integrity_impact=_clean_text(data.get("integrityImpact"), max_len=32),
                availability_impact=_clean_text(data.get("availabilityImpact"), max_len=32),
                source="CVE.org",
            )
    return CvssMetrics()


def _status_from_res(res: Any) -> str:
    if res.blocked_ssrf:
        return "BLOCKED_SSRF"
    if res.timed_out:
        return "TIMEOUT"
    if res.rate_limited:
        return "RATE_LIMITED"
    if res.status_code == 404:
        return "NOT_FOUND"
    return "UNAVAILABLE"


class NvdClient:
    """Async NIST NVD v2.0 CVE & keyword/product client with caching & rate-limit awareness."""

    provider_name = "NVD"

    def __init__(
        self,
        api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
        *,
        api_key: str | None = None,
        timeout: float = 8.0,
        max_concurrency: int = 2,
        cache_ttl_seconds: float = 3600.0,
        vuln_repo: VulnerabilityRepository | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._api_url = api_url.strip().rstrip("?")
        self._api_key = api_key.strip() if api_key else None
        self._timeout = timeout
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._cache_ttl = cache_ttl_seconds
        self._repo = vuln_repo
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def get_cve(
        self, cve_id: str
    ) -> tuple[CveRecord | None, VulnerabilityProviderStatus]:
        now = self._wall_clock()
        norm_id = normalize_cve_id(cve_id)
        cached = self._read_cache(f"cve:{norm_id}", now)
        if cached is not None and isinstance(cached.get("vulnerabilities"), list):
            parsed = [
                rec
                for item in cached["vulnerabilities"]
                if (rec := parse_nvd_cve_item(item, retrieved_at=now)) is not None
            ]
            return (
                parsed[0] if parsed else None,
                VulnerabilityProviderStatus(
                    provider_name=self.provider_name,
                    status="SUCCESS" if parsed else "NOT_FOUND",
                    cached=True,
                    retrieved_at=now,
                ),
            )

        headers = {"accept": "application/json"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        res = await safe_http_get_json(
            self._api_url,
            timeout=self._timeout,
            headers=headers,
            params={"cveId": norm_id},
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=2_097_152,
            semaphore=self._semaphore,
            max_retries=1,
        )
        if not res.ok:
            return None, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status=_status_from_res(res),
                retrieved_at=now,
                error_message=res.error_message,
            )

        if not isinstance(res.payload, Mapping):
            return None, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="UNAVAILABLE",
                retrieved_at=now,
                error_message="NVD returned an invalid payload.",
            )

        vulns = res.payload.get("vulnerabilities")
        if not isinstance(vulns, list):
            return None, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="UNAVAILABLE",
                retrieved_at=now,
                error_message="NVD response missing vulnerabilities list.",
            )
        self._write_cache(
            f"cve:{norm_id}", {"vulnerabilities": vulns[:5]}, now
        )
        parsed = [
            rec
            for item in vulns
            if isinstance(item, Mapping)
            and (rec := parse_nvd_cve_item(item, retrieved_at=now)) is not None
        ]
        return (
            parsed[0] if parsed else None,
            VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="SUCCESS" if parsed else "NOT_FOUND",
                retrieved_at=now,
            ),
        )

    async def search_product(
        self, product: str, *, max_results: int = 20
    ) -> tuple[list[CveRecord], VulnerabilityProviderStatus]:
        now = self._wall_clock()
        query = product.strip().lower()
        cache_key = f"kw:{query}:{max_results}"
        cached = self._read_cache(cache_key, now)
        if cached is not None and isinstance(cached.get("vulnerabilities"), list):
            parsed = [
                rec
                for item in cached["vulnerabilities"]
                if isinstance(item, Mapping)
                and (rec := parse_nvd_cve_item(item, retrieved_at=now)) is not None
            ]
            return parsed, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="SUCCESS",
                cached=True,
                retrieved_at=now,
            )

        headers = {"accept": "application/json"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        res = await safe_http_get_json(
            self._api_url,
            timeout=self._timeout,
            headers=headers,
            params={
                "keywordSearch": query,
                "resultsPerPage": str(max(1, min(max_results, 50))),
            },
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=2_097_152,
            semaphore=self._semaphore,
            max_retries=1,
        )
        if not res.ok:
            return [], VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status=_status_from_res(res),
                retrieved_at=now,
                error_message=res.error_message,
            )

        if not isinstance(res.payload, Mapping) or not isinstance(
            res.payload.get("vulnerabilities"), list
        ):
            return [], VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="UNAVAILABLE",
                retrieved_at=now,
                error_message="NVD search returned invalid payload.",
            )

        vulns = res.payload["vulnerabilities"][:max_results]
        self._write_cache(cache_key, {"vulnerabilities": vulns}, now)
        parsed = [
            rec
            for item in vulns
            if isinstance(item, Mapping)
            and (rec := parse_nvd_cve_item(item, retrieved_at=now)) is not None
        ]
        return parsed, VulnerabilityProviderStatus(
            provider_name=self.provider_name,
            status="SUCCESS",
            retrieved_at=now,
        )

    def _read_cache(self, cache_key: str, now: datetime) -> dict[str, Any] | None:
        if self._repo is None or self._cache_ttl <= 0:
            return None
        try:
            return self._repo.get_cached("nvd", cache_key, now=now)
        except Exception:  # noqa: BLE001
            return None

    def _write_cache(
        self, cache_key: str, payload: dict[str, Any], now: datetime
    ) -> None:
        if self._repo is None or self._cache_ttl <= 0:
            return
        try:
            self._repo.set_cached(
                "nvd", cache_key, payload, ttl_seconds=self._cache_ttl, now=now
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("NVD cache write skipped (%s).", type(exc).__name__)


class CisaKevClient:
    """Async CISA Known Exploited Vulnerabilities (KEV) Catalog feed client."""

    provider_name = "CISA-KEV"

    def __init__(
        self,
        feed_url: str = "https://www.cisa.gov/sites/default/files/feeds/json/known_exploited_vulnerabilities.json",
        *,
        timeout: float = 8.0,
        max_response_bytes: int = 4_194_304,
        cache_ttl_seconds: float = 43200.0,
        vuln_repo: VulnerabilityRepository | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._feed_url = feed_url.strip()
        self._timeout = timeout
        self._max_bytes = max_response_bytes
        self._cache_ttl = cache_ttl_seconds
        self._repo = vuln_repo
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def get_catalog_map(
        self,
    ) -> tuple[dict[str, KevEntry], VulnerabilityProviderStatus]:
        now = self._wall_clock()
        if self._repo is not None and self._cache_ttl > 0:
            try:
                cached = self._repo.get_cached("cisa_kev", "catalog", now=now)
                if isinstance(cached, Mapping) and isinstance(
                    cached.get("entries"), Mapping
                ):
                    restored = {
                        k: KevEntry(**v)
                        for k, v in cached["entries"].items()
                        if isinstance(v, Mapping)
                    }
                    return restored, VulnerabilityProviderStatus(
                        provider_name=self.provider_name,
                        status="SUCCESS",
                        cached=True,
                        retrieved_at=now,
                    )
            except Exception as exc:  # noqa: BLE001
                logger.debug("KEV cache read skipped (%s).", type(exc).__name__)

        res = await safe_http_get_json(
            self._feed_url,
            timeout=self._timeout,
            headers={"accept": "application/json"},
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=self._max_bytes,
            max_retries=1,
        )
        if not res.ok:
            return {}, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status=_status_from_res(res),
                retrieved_at=now,
                error_message=res.error_message,
            )

        if not isinstance(res.payload, Mapping) or not isinstance(
            res.payload.get("vulnerabilities"), list
        ):
            return {}, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="UNAVAILABLE",
                retrieved_at=now,
                error_message="CISA KEV feed returned an invalid payload.",
            )

        entries: dict[str, KevEntry] = {}
        for item in res.payload["vulnerabilities"]:
            if not isinstance(item, Mapping):
                continue
            raw_id = item.get("cveID")
            if not isinstance(raw_id, str):
                continue
            try:
                cve_id = normalize_cve_id(raw_id)
            except ValueError:
                continue
            entries[cve_id] = KevEntry(
                listed=True,
                vendor_project=_clean_text(item.get("vendorProject"), max_len=128),
                product=_clean_text(item.get("product"), max_len=128),
                date_added=_clean_text(item.get("dateAdded"), max_len=32),
                due_date=_clean_text(item.get("dueDate"), max_len=32),
                required_action=_clean_text(item.get("requiredAction"), max_len=500),
                known_ransomware=_clean_text(
                    item.get("knownRansomwareCampaignUse"), max_len=64
                ),
                notes=_clean_text(item.get("shortDescription"), max_len=500),
                source="CISA-KEV",
            )

        if self._repo is not None and self._cache_ttl > 0:
            try:
                self._repo.set_cached(
                    "cisa_kev",
                    "catalog",
                    {"entries": {k: v.model_dump(mode="json") for k, v in entries.items()}},
                    ttl_seconds=self._cache_ttl,
                    now=now,
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("KEV cache write skipped (%s).", type(exc).__name__)

        return entries, VulnerabilityProviderStatus(
            provider_name=self.provider_name,
            status="SUCCESS",
            retrieved_at=now,
        )


class FirstEpssClient:
    """Async FIRST EPSS exploitation probability API client."""

    provider_name = "FIRST-EPSS"

    def __init__(
        self,
        api_url: str = "https://api.first.org/data/v1/epss",
        *,
        timeout: float = 8.0,
        cache_ttl_seconds: float = 21600.0,
        vuln_repo: VulnerabilityRepository | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._api_url = api_url.strip().rstrip("?")
        self._timeout = timeout
        self._cache_ttl = cache_ttl_seconds
        self._repo = vuln_repo
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def get_scores(
        self, cve_ids: Sequence[str]
    ) -> tuple[dict[str, EpssMetrics], VulnerabilityProviderStatus]:
        now = self._wall_clock()
        normalized_ids = list(
            dict.fromkeys(normalize_cve_id(cid) for cid in cve_ids)
        )
        if not normalized_ids:
            return {}, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="SUCCESS",
                retrieved_at=now,
            )

        found: dict[str, EpssMetrics] = {}
        missing: list[str] = []
        for cid in normalized_ids:
            cached = self._read_cache(cid, now)
            if cached is not None:
                found[cid] = EpssMetrics(**cached)
            else:
                missing.append(cid)

        if not missing:
            return found, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="SUCCESS",
                cached=True,
                retrieved_at=now,
            )

        for start in range(0, len(missing), 30):
            batch = missing[start : start + 30]
            res = await safe_http_get_json(
                self._api_url,
                timeout=self._timeout,
                headers={"accept": "application/json"},
                params={"cve": ",".join(batch)},
                transport=self._transport,
                hostname_validator=self._hostname_validator,
                max_retries=1,
            )
            if not res.ok:
                return found, VulnerabilityProviderStatus(
                    provider_name=self.provider_name,
                    status=_status_from_res(res),
                    retrieved_at=now,
                    error_message=res.error_message,
                )

            if not isinstance(res.payload, Mapping) or not isinstance(
                res.payload.get("data"), list
            ):
                return found, VulnerabilityProviderStatus(
                    provider_name=self.provider_name,
                    status="UNAVAILABLE",
                    retrieved_at=now,
                    error_message="FIRST EPSS API returned an invalid payload.",
                )

            for item in res.payload["data"]:
                if not isinstance(item, Mapping):
                    continue
                raw_cid = item.get("cve")
                if not isinstance(raw_cid, str):
                    continue
                try:
                    cid = normalize_cve_id(raw_cid)
                except ValueError:
                    continue
                epss_val = _parse_unit_float(item.get("epss"))
                pct_val = _parse_unit_float(item.get("percentile"))
                metrics = EpssMetrics(
                    epss_score=epss_val,
                    percentile=pct_val,
                    date=_clean_text(item.get("date"), max_len=32),
                    source="FIRST-EPSS",
                )
                found[cid] = metrics
                self._write_cache(cid, metrics.model_dump(mode="json"), now)

        return found, VulnerabilityProviderStatus(
            provider_name=self.provider_name,
            status="SUCCESS",
            retrieved_at=now,
        )

    def _read_cache(self, cve_id: str, now: datetime) -> dict[str, Any] | None:
        if self._repo is None or self._cache_ttl <= 0:
            return None
        try:
            return self._repo.get_cached("epss", cve_id, now=now)
        except Exception:  # noqa: BLE001
            return None

    def _write_cache(
        self, cve_id: str, payload: dict[str, Any], now: datetime
    ) -> None:
        if self._repo is None or self._cache_ttl <= 0:
            return
        try:
            self._repo.set_cached(
                "epss", cve_id, payload, ttl_seconds=self._cache_ttl, now=now
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("EPSS cache write skipped (%s).", type(exc).__name__)


class CveOrgClient:
    """Async CVE Program Services (cveawg.mitre.org) v5 API client."""

    provider_name = "CVE.org"

    def __init__(
        self,
        api_url: str = "https://cveawg.mitre.org/api/cve",
        *,
        timeout: float = 8.0,
        cache_ttl_seconds: float = 3600.0,
        vuln_repo: VulnerabilityRepository | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._api_url = api_url.strip().rstrip("/")
        self._timeout = timeout
        self._cache_ttl = cache_ttl_seconds
        self._repo = vuln_repo
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def get_cve(
        self, cve_id: str
    ) -> tuple[CveRecord | None, VulnerabilityProviderStatus]:
        now = self._wall_clock()
        norm_id = normalize_cve_id(cve_id)
        if self._repo is not None and self._cache_ttl > 0:
            try:
                cached = self._repo.get_cached("cve_org", norm_id, now=now)
                if isinstance(cached, Mapping):
                    rec = parse_cve_org_record(cached, retrieved_at=now)
                    return rec, VulnerabilityProviderStatus(
                        provider_name=self.provider_name,
                        status="SUCCESS" if rec else "NOT_FOUND",
                        cached=True,
                        retrieved_at=now,
                    )
            except Exception as exc:  # noqa: BLE001
                logger.debug("CVE.org cache read skipped (%s).", type(exc).__name__)

        res = await safe_http_get_json(
            f"{self._api_url}/{quote(norm_id, safe='')}",
            timeout=self._timeout,
            headers={"accept": "application/json"},
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_retries=1,
        )
        if not res.ok:
            return None, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status=_status_from_res(res),
                retrieved_at=now,
                error_message=res.error_message,
            )

        rec = parse_cve_org_record(res.payload, retrieved_at=now)
        if rec is None:
            return None, VulnerabilityProviderStatus(
                provider_name=self.provider_name,
                status="UNAVAILABLE",
                retrieved_at=now,
                error_message="CVE.org returned an invalid payload.",
            )

        if self._repo is not None and self._cache_ttl > 0 and isinstance(
            res.payload, dict
        ):
            try:
                self._repo.set_cached(
                    "cve_org",
                    norm_id,
                    res.payload,
                    ttl_seconds=self._cache_ttl,
                    now=now,
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("CVE.org cache write skipped (%s).", type(exc).__name__)

        return rec, VulnerabilityProviderStatus(
            provider_name=self.provider_name,
            status="SUCCESS",
            retrieved_at=now,
        )


def _parse_unit_float(raw: Any) -> float | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        return val if 0.0 <= val <= 1.0 else None
    if isinstance(raw, str):
        try:
            val = float(raw.strip())
            return val if 0.0 <= val <= 1.0 else None
        except ValueError:
            return None
    return None


def merge_cve_records(
    *,
    cve_id: str,
    nvd: CveRecord | None,
    cve_org: CveRecord | None,
    epss: EpssMetrics | None,
    kev: KevEntry | None,
    retrieved_at: datetime,
) -> CveRecord | None:
    """Merge multi-source CVE records without overwriting or fabricating official scores."""
    if nvd is None and cve_org is None and (kev is None or not kev.listed):
        return None

    base = nvd or cve_org
    description = (
        nvd.description
        if (nvd and nvd.description)
        else (cve_org.description if cve_org and cve_org.description else None)
    )
    if description is None and kev and kev.notes:
        description = kev.notes

    vendors = list(
        dict.fromkeys(
            (nvd.affected_vendors if nvd else [])
            + (cve_org.affected_vendors if cve_org else [])
            + ([kev.vendor_project.lower()] if kev and kev.vendor_project else [])
        )
    )
    products = list(
        dict.fromkeys(
            (nvd.affected_products if nvd else [])
            + (cve_org.affected_products if cve_org else [])
            + ([kev.product.lower()] if kev and kev.product else [])
        )
    )
    ranges = list(nvd.affected_ranges if nvd else [])
    if not ranges and cve_org:
        ranges = list(cve_org.affected_ranges)

    cwes = list(
        dict.fromkeys(
            (nvd.cwes if nvd else []) + (cve_org.cwes if cve_org else [])
        )
    )
    refs = list(
        dict.fromkeys(
            (nvd.references if nvd else [])
            + (cve_org.references if cve_org else [])
        )
    )[:25]

    remediation = nvd.remediation if nvd and nvd.remediation else None
    if kev and kev.required_action:
        remediation = (
            f"CISA KEV required action: {kev.required_action}"
            + (f" ({remediation})" if remediation else "")
        )

    sources: list[str] = []
    if nvd:
        sources.append("NVD")
    if cve_org:
        sources.append("CVE.org")
    if epss and epss.epss_score is not None:
        sources.append("FIRST-EPSS")
    if kev and kev.listed:
        sources.append("CISA-KEV")

    return CveRecord(
        cve_id=cve_id,
        description=description,
        affected_vendors=vendors,
        affected_products=products,
        affected_ranges=ranges,
        cvss=base.cvss if base else CvssMetrics(),
        epss=epss or EpssMetrics(),
        kev=kev or KevEntry(listed=False),
        cwes=cwes,
        references=refs,
        remediation=remediation,
        published_at=base.published_at if base else None,
        last_modified_at=base.last_modified_at if base else None,
        sources=sources,
        retrieved_at=retrieved_at,
    )
