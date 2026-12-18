import asyncio
import logging
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from bot.detector import detect_target
from core.discovery.models import (
    DiscoveryConfidence,
    DiscoveryProviderStatus,
    DiscoverySubdomain,
)
from core.domain_intel.dns_client import DnsIntelligenceClient
from core.domain_intel.network import (
    HostnameValidator,
    SsrfBlockedError,
    is_restricted_hostname,
    is_restricted_ip,
    resolve_host_ips_safely,
    safe_http_get_json,
    validate_intel_target,
)
from database.discovery_repository import DiscoveryRepository

logger = logging.getLogger(__name__)

_SOURCE_RELIABILITY = {
    "crt.sh": 0.8,
    "dns": 0.9,
    "m8_intel": 0.85,
    "passive_dns": 0.75,
}


def normalize_root_domain(raw_target: str) -> str:
    """Validate and extract the normalized ASCII hostname for subdomain discovery."""
    detected = validate_intel_target(raw_target)
    if detected["type"] == "ip":
        raise ValueError(
            "Discovery requires a public domain or URL, not a bare IP address."
        )
    domain = detected.get("domain", "").strip().lower().rstrip(".")
    if not domain or is_restricted_hostname(domain):
        raise SsrfBlockedError(
            "Discovery target points to a non-public or restricted hostname."
        )
    return domain


def normalize_discovered_hostname(raw_host: str) -> str | None:
    """Normalize an IDNA hostname candidate, stripping wildcard prefixes."""
    if not isinstance(raw_host, str):
        return None
    cleaned = raw_host.strip().lower().rstrip(".")
    cleaned = cleaned.removeprefix("*.")
    if not cleaned or "*" in cleaned:
        return None
    detected = detect_target(cleaned)
    if not detected["valid"] or detected["type"] != "domain":
        return None
    host = detected.get("domain", "").lower().rstrip(".")
    if not host or is_restricted_hostname(host):
        return None
    return host


def is_subdomain_of(hostname: str, root_domain: str) -> bool:
    """Return True if hostname equals root_domain or is a strict DNS subdomain."""
    norm_host = hostname.strip().lower().rstrip(".")
    norm_root = root_domain.strip().lower().rstrip(".")
    return norm_host == norm_root or norm_host.endswith(f".{norm_root}")


def _parse_ct_timestamp(raw: Any) -> datetime | None:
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


def parse_crt_sh_records(
    payload: Any, root_domain: str, *, max_hosts: int = 500
) -> dict[str, dict[str, Any]]:
    """Extract normalized in-scope subdomains and timestamps from crt.sh JSON."""
    if not isinstance(payload, list):
        return {}
    discovered: dict[str, dict[str, Any]] = {}
    for entry in payload[:2000]:
        if len(discovered) >= max_hosts:
            break
        if not isinstance(entry, Mapping):
            continue
        ts = _parse_ct_timestamp(
            entry.get("entry_timestamp") or entry.get("not_before")
        )
        candidates: list[str] = []
        raw_names = entry.get("name_value")
        if isinstance(raw_names, str):
            candidates.extend(raw_names.splitlines())
        common_name = entry.get("common_name")
        if isinstance(common_name, str):
            candidates.append(common_name)

        for raw in candidates:
            host = normalize_discovered_hostname(raw)
            if not host or not is_subdomain_of(host, root_domain):
                continue
            bucket = discovered.setdefault(
                host,
                {
                    "first_seen": ts,
                    "last_seen": ts,
                    "evidence": "Certificate Transparency log entry",
                },
            )
            if ts is not None:
                if bucket["first_seen"] is None or ts < bucket["first_seen"]:
                    bucket["first_seen"] = ts
                if bucket["last_seen"] is None or ts > bucket["last_seen"]:
                    bucket["last_seen"] = ts
    return discovered


def parse_passive_dns_payload(
    payload: Any, root_domain: str
) -> dict[str, dict[str, Any]]:
    """Normalize passive DNS provider JSON into in-scope subdomains."""
    discovered: dict[str, dict[str, Any]] = {}
    items: list[Any] = []
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, Mapping):
        for key in ("subdomains", "records", "results", "data"):
            val = payload.get(key)
            if isinstance(val, list):
                items = val
                break

    for item in items:
        raw_name = None
        first_seen = None
        last_seen = None
        if isinstance(item, str):
            raw_name = (
                item if "." in item else f"{item}.{root_domain}"
            )
        elif isinstance(item, Mapping):
            raw_val = (
                item.get("hostname")
                or item.get("subdomain")
                or item.get("domain")
                or item.get("rrname")
            )
            if isinstance(raw_val, str):
                raw_name = (
                    raw_val
                    if "." in raw_val
                    else f"{raw_val}.{root_domain}"
                )
            first_seen = _parse_ct_timestamp(item.get("first_seen"))
            last_seen = _parse_ct_timestamp(item.get("last_seen"))
        if not raw_name:
            continue
        host = normalize_discovered_hostname(raw_name)
        if not host or not is_subdomain_of(host, root_domain):
            continue
        discovered[host] = {
            "first_seen": first_seen,
            "last_seen": last_seen,
            "evidence": "Passive DNS dataset entry",
        }
    return discovered


class PassiveSubdomainCollector:
    """Collects, deduplicates, caches, and resolves subdomains passively."""

    def __init__(
        self,
        *,
        dns_client: DnsIntelligenceClient,
        ct_url: str = "https://crt.sh",
        passive_dns_url: str | None = None,
        passive_dns_api_key: str | None = None,
        timeout: float = 6.0,
        max_subdomains: int = 50,
        max_concurrency: int = 3,
        max_response_bytes: int = 524_288,
        discovery_repo: DiscoveryRepository | None = None,
        cache_ttl_seconds: float = 1800.0,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._dns = dns_client
        self._ct_url = ct_url.strip().rstrip("/")
        self._passive_dns_url = (
            passive_dns_url.strip().rstrip("/") if passive_dns_url else None
        )
        self._passive_dns_api_key = (
            passive_dns_api_key.strip() if passive_dns_api_key else None
        )
        self._timeout = timeout
        self._max_subdomains = max_subdomains
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._max_response_bytes = max_response_bytes
        self._repo = discovery_repo
        self._cache_ttl = cache_ttl_seconds
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def collect(
        self,
        root_domain: str,
        *,
        seed_hostnames: Mapping[str, str] | None = None,
    ) -> tuple[list[DiscoverySubdomain], list[DiscoveryProviderStatus], dict[str, bool]]:
        now = self._wall_clock()
        cache_flags: dict[str, bool] = {}

        ct_task = self._fetch_ct_subdomains(root_domain, now=now)
        pdns_task = self._fetch_passive_dns(root_domain, now=now)
        dns_seed_task = self._collect_dns_records_seed(root_domain)

        ct_res, pdns_res, dns_seed = await asyncio.gather(
            ct_task, pdns_task, dns_seed_task
        )
        ct_map, ct_status, ct_cached = ct_res
        pdns_map, pdns_status, pdns_cached = pdns_res
        dns_map, dns_status = dns_seed

        cache_flags["crt.sh"] = ct_cached
        cache_flags["passive_dns"] = pdns_cached
        statuses = [ct_status, pdns_status, dns_status]

        merged: dict[str, dict[str, Any]] = {}
        self._merge_bucket(merged, root_domain, "dns", {root_domain: {"evidence": "Submitted root domain"}})
        self._merge_bucket(merged, root_domain, "crt.sh", ct_map)
        self._merge_bucket(merged, root_domain, "passive_dns", pdns_map)
        self._merge_bucket(merged, root_domain, "dns", dns_map)
        if seed_hostnames:
            normalized_seeds = {}
            for raw_host, evidence in seed_hostnames.items():
                host = normalize_discovered_hostname(raw_host)
                if host and is_subdomain_of(host, root_domain):
                    normalized_seeds[host] = {"evidence": evidence}
            if normalized_seeds:
                self._merge_bucket(merged, root_domain, "m8_intel", normalized_seeds)

        # Prioritize root domain first, then highest source count, alphabetically
        ordered_hosts = sorted(
            merged.keys(),
            key=lambda h: (
                0 if h == root_domain else 1,
                -len(merged[h]["sources"]),
                h,
            ),
        )[: self._max_subdomains]

        resolved_dns = await asyncio.gather(
            *(self._resolve_host(host) for host in ordered_hosts)
        )

        subdomains: list[DiscoverySubdomain] = []
        for host, (ipv4, ipv6) in zip(ordered_hosts, resolved_dns, strict=True):
            entry = merged[host]
            sources = sorted(entry["sources"])
            reliability = max(
                _SOURCE_RELIABILITY.get(src, 0.6) for src in sources
            )
            confidence: DiscoveryConfidence = (
                "HIGH"
                if (len(sources) >= 2 or bool(ipv4 or ipv6))
                else "MEDIUM"
                if any(src in {"crt.sh", "passive_dns", "m8_intel"} for src in sources)
                else "LOW"
            )
            subdomains.append(
                DiscoverySubdomain(
                    hostname=host,
                    root_domain=root_domain,
                    sources=sources,
                    first_seen=entry["first_seen"],
                    last_seen=entry["last_seen"],
                    confidence=confidence,
                    source_reliability=reliability,
                    resolved_ipv4=ipv4,
                    resolved_ipv6=ipv6,
                    evidence="; ".join(sorted(entry["evidences"])),
                )
            )
        return subdomains, statuses, cache_flags

    @staticmethod
    def _merge_bucket(
        merged: dict[str, dict[str, Any]],
        root_domain: str,
        source_name: str,
        items: Mapping[str, dict[str, Any]],
    ) -> None:
        for host, info in items.items():
            if not is_subdomain_of(host, root_domain):
                continue
            slot = merged.setdefault(
                host,
                {
                    "sources": set(),
                    "first_seen": None,
                    "last_seen": None,
                    "evidences": set(),
                },
            )
            slot["sources"].add(source_name)
            ev = info.get("evidence")
            if isinstance(ev, str) and ev:
                slot["evidences"].add(ev)
            f_seen = info.get("first_seen")
            l_seen = info.get("last_seen")
            if isinstance(f_seen, datetime) and (
                slot["first_seen"] is None or f_seen < slot["first_seen"]
            ):
                slot["first_seen"] = f_seen
            if isinstance(l_seen, datetime) and (
                slot["last_seen"] is None or l_seen > slot["last_seen"]
            ):
                slot["last_seen"] = l_seen

    async def _fetch_ct_subdomains(
        self, root_domain: str, *, now: datetime
    ) -> tuple[dict[str, dict[str, Any]], DiscoveryProviderStatus, bool]:
        if not self._ct_url:
            return (
                {},
                DiscoveryProviderStatus(
                    provider_name="CertificateTransparency",
                    status="DISABLED",
                ),
                False,
            )

        cached = self._read_cache("crt.sh", root_domain, root_domain, now)
        if cached is not None and isinstance(cached.get("items"), Mapping):
            restored = {
                host: {
                    "first_seen": _parse_ct_timestamp(meta.get("first_seen")),
                    "last_seen": _parse_ct_timestamp(meta.get("last_seen")),
                    "evidence": meta.get("evidence", "Certificate Transparency log entry"),
                }
                for host, meta in cached["items"].items()
                if isinstance(meta, Mapping)
            }
            return (
                restored,
                DiscoveryProviderStatus(
                    provider_name="CertificateTransparency",
                    status="SUCCESS",
                    item_count=len(restored),
                    cached=True,
                ),
                True,
            )

        res = await safe_http_get_json(
            f"{self._ct_url}/",
            timeout=self._timeout,
            params={"q": f"%.{root_domain}", "output": "json"},
            headers={"accept": "application/json"},
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=self._max_response_bytes,
            semaphore=self._semaphore,
            max_retries=1,
        )
        if not res.ok:
            status = (
                "BLOCKED_SSRF"
                if res.blocked_ssrf
                else "TIMEOUT"
                if res.timed_out
                else "RATE_LIMITED"
                if res.rate_limited
                else "UNAVAILABLE"
            )
            return (
                {},
                DiscoveryProviderStatus(
                    provider_name="CertificateTransparency",
                    status=status,
                    error_message=res.error_message,
                ),
                False,
            )

        parsed = parse_crt_sh_records(res.payload, root_domain)
        serializable = {
            host: {
                "first_seen": meta["first_seen"].isoformat()
                if meta["first_seen"]
                else None,
                "last_seen": meta["last_seen"].isoformat()
                if meta["last_seen"]
                else None,
                "evidence": meta["evidence"],
            }
            for host, meta in parsed.items()
        }
        self._write_cache(
            "crt.sh", root_domain, root_domain, {"items": serializable}, now
        )
        return (
            parsed,
            DiscoveryProviderStatus(
                provider_name="CertificateTransparency",
                status="SUCCESS",
                item_count=len(parsed),
            ),
            False,
        )

    async def _fetch_passive_dns(
        self, root_domain: str, *, now: datetime
    ) -> tuple[dict[str, dict[str, Any]], DiscoveryProviderStatus, bool]:
        if not self._passive_dns_url:
            return (
                {},
                DiscoveryProviderStatus(
                    provider_name="PassiveDNS",
                    status="NOT_CONFIGURED",
                ),
                False,
            )

        cached = self._read_cache("passive_dns", root_domain, root_domain, now)
        if cached is not None and isinstance(cached.get("items"), Mapping):
            restored = {
                host: {
                    "first_seen": _parse_ct_timestamp(meta.get("first_seen")),
                    "last_seen": _parse_ct_timestamp(meta.get("last_seen")),
                    "evidence": meta.get("evidence", "Passive DNS dataset entry"),
                }
                for host, meta in cached["items"].items()
                if isinstance(meta, Mapping)
            }
            return (
                restored,
                DiscoveryProviderStatus(
                    provider_name="PassiveDNS",
                    status="SUCCESS",
                    item_count=len(restored),
                    cached=True,
                ),
                True,
            )

        headers = {"accept": "application/json"}
        if self._passive_dns_api_key:
            headers["Authorization"] = f"Bearer {self._passive_dns_api_key}"
            headers["x-apikey"] = self._passive_dns_api_key
        target_url = f"{self._passive_dns_url}/{quote(root_domain, safe='')}"
        res = await safe_http_get_json(
            target_url,
            timeout=self._timeout,
            headers=headers,
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            max_bytes=self._max_response_bytes,
            semaphore=self._semaphore,
            max_retries=1,
        )
        if not res.ok:
            status = (
                "BLOCKED_SSRF"
                if res.blocked_ssrf
                else "TIMEOUT"
                if res.timed_out
                else "RATE_LIMITED"
                if res.rate_limited
                else "UNAVAILABLE"
            )
            return (
                {},
                DiscoveryProviderStatus(
                    provider_name="PassiveDNS",
                    status=status,
                    error_message=res.error_message,
                ),
                False,
            )

        parsed = parse_passive_dns_payload(res.payload, root_domain)
        serializable = {
            host: {
                "first_seen": meta["first_seen"].isoformat()
                if meta["first_seen"]
                else None,
                "last_seen": meta["last_seen"].isoformat()
                if meta["last_seen"]
                else None,
                "evidence": meta["evidence"],
            }
            for host, meta in parsed.items()
        }
        self._write_cache(
            "passive_dns", root_domain, root_domain, {"items": serializable}, now
        )
        return (
            parsed,
            DiscoveryProviderStatus(
                provider_name="PassiveDNS",
                status="SUCCESS",
                item_count=len(parsed),
            ),
            False,
        )

    async def _collect_dns_records_seed(
        self, root_domain: str
    ) -> tuple[dict[str, dict[str, Any]], DiscoveryProviderStatus]:
        try:
            dns = await self._dns.lookup("domain", root_domain)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate provider error
            logger.warning("DNS seed lookup failed (%s).", type(exc).__name__)
            return (
                {},
                DiscoveryProviderStatus(
                    provider_name="DNS-Seed",
                    status="UNAVAILABLE",
                    error_message="DNS seed lookup failed.",
                ),
            )

        found: dict[str, dict[str, Any]] = {}
        for rec in dns.records:
            for token in rec.value.replace(",", " ").split():
                cand = normalize_discovered_hostname(token)
                if cand and is_subdomain_of(cand, root_domain):
                    found[cand] = {
                        "evidence": f"DNS {rec.record_type} record reference",
                    }
        return (
            found,
            DiscoveryProviderStatus(
                provider_name="DNS-Seed",
                status=dns.status.value,
                item_count=len(found),
                error_message=dns.error_message,
            ),
        )

    async def _resolve_host(self, hostname: str) -> tuple[list[str], list[str]]:
        try:
            async with self._semaphore:
                dns = await self._dns.lookup("domain", hostname)
            ipv4 = [ip for ip in dns.resolved_ipv4 if not is_restricted_ip(ip)]
            ipv6 = [ip for ip in dns.resolved_ipv6 if not is_restricted_ip(ip)]
            return ipv4, ipv6
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - best-effort DNS resolution
            return [], []

    def _read_cache(
        self, provider: str, root_domain: str, cache_key: str, now: datetime
    ) -> dict[str, Any] | None:
        if self._repo is None or self._cache_ttl <= 0:
            return None
        try:
            return self._repo.get_cached(provider, root_domain, cache_key, now=now)
        except Exception:  # noqa: BLE001
            return None

    def _write_cache(
        self,
        provider: str,
        root_domain: str,
        cache_key: str,
        payload: dict[str, Any],
        now: datetime,
    ) -> None:
        if self._repo is None or self._cache_ttl <= 0:
            return
        try:
            self._repo.set_cached(
                provider,
                root_domain,
                cache_key,
                payload,
                ttl_seconds=self._cache_ttl,
                now=now,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug(
                "Discovery cache write skipped (%s).", type(exc).__name__
            )
