import asyncio
import ipaddress
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx

from core.domain_intel.models import (
    DnsIntelligence,
    DnsRecord,
    DnsRecordType,
    IntelLookupStatus,
)
from core.domain_intel.network import (
    HostnameValidator,
    is_restricted_ip,
    resolve_host_ips_safely,
    safe_http_get_json,
)
from core.models import TargetType

logger = logging.getLogger(__name__)

_DOMAIN_RECORD_TYPES: tuple[DnsRecordType, ...] = (
    "A",
    "AAAA",
    "MX",
    "NS",
    "TXT",
    "CNAME",
    "SOA",
)
_DNS_TYPE_CODES: dict[int, DnsRecordType] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
}


class DnsIntelligenceClient:
    """Async DNS intelligence collector using DNS-over-HTTPS JSON."""

    source_name = "DNS-over-HTTPS"

    def __init__(
        self,
        resolver_url: str = "https://cloudflare-dns.com/dns-query",
        *,
        timeout: float = 5.0,
        max_records: int = 20,
        max_concurrency: int = 4,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._resolver_url = resolver_url.strip()
        self._timeout = timeout
        self._max_records = max_records
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def lookup(
        self, target_type: TargetType, normalized_target: str
    ) -> DnsIntelligence:
        now = self._wall_clock()
        if target_type == "ip":
            return await self._lookup_ip_ptr(normalized_target, now=now)

        if target_type not in {"domain", "url"}:
            return DnsIntelligence(
                status=IntelLookupStatus.UNSUPPORTED,
                source=self.source_name,
                retrieved_at=now,
                error_message="DNS lookup is unsupported for this target type.",
            )

        results = await asyncio.gather(
            *(
                self._query_record_type(normalized_target, rtype)
                for rtype in _DOMAIN_RECORD_TYPES
            )
        )

        records: list[DnsRecord] = []
        record_statuses: dict[str, IntelLookupStatus] = {}
        ipv4_list: list[str] = []
        ipv6_list: list[str] = []
        errors = 0
        timeouts = 0
        blocked = 0
        successes = 0

        for rtype, status, parsed_records in results:
            record_statuses[rtype] = status
            if status == IntelLookupStatus.SUCCESS:
                successes += 1
            elif status == IntelLookupStatus.TIMEOUT:
                timeouts += 1
            elif status == IntelLookupStatus.BLOCKED_SSRF:
                blocked += 1
            elif status == IntelLookupStatus.RESOLVER_ERROR:
                errors += 1

            for rec in parsed_records[: self._max_records]:
                records.append(rec)
                if rec.record_type == "A":
                    try:
                        ip = str(ipaddress.IPv4Address(rec.value))
                        if ip not in ipv4_list:
                            ipv4_list.append(ip)
                    except ValueError:
                        pass
                elif rec.record_type == "AAAA":
                    try:
                        ip = str(ipaddress.IPv6Address(rec.value))
                        if ip not in ipv6_list:
                            ipv6_list.append(ip)
                    except ValueError:
                        pass

        # Collect PTR records for resolved public IPs (best-effort).
        public_ips = [
            ip for ip in (ipv4_list + ipv6_list) if not is_restricted_ip(ip)
        ]
        if public_ips:
            ptr_results = await asyncio.gather(
                *(self._query_ptr_for_ip(ip) for ip in public_ips[:4])
            )
            any_ptr = False
            for _ip, ptr_status, ptr_records in ptr_results:
                if ptr_status == IntelLookupStatus.SUCCESS:
                    any_ptr = True
                records.extend(ptr_records[: self._max_records])
            record_statuses["PTR"] = (
                IntelLookupStatus.SUCCESS
                if any_ptr
                else IntelLookupStatus.NO_RECORD
            )
        else:
            record_statuses["PTR"] = IntelLookupStatus.NO_RECORD

        overall_status = _aggregate_dns_status(
            successes=successes,
            timeouts=timeouts,
            errors=errors,
            blocked=blocked,
            total=len(_DOMAIN_RECORD_TYPES),
        )
        error_message = None
        if overall_status == IntelLookupStatus.BLOCKED_SSRF:
            error_message = "DNS resolver blocked by SSRF policy."
        elif overall_status == IntelLookupStatus.TIMEOUT:
            error_message = "DNS resolution timed out."
        elif overall_status == IntelLookupStatus.RESOLVER_ERROR:
            error_message = "DNS resolver failed to answer."
        elif overall_status == IntelLookupStatus.NO_RECORD:
            error_message = "No DNS records were returned for this domain."

        return DnsIntelligence(
            status=overall_status,
            records=records,
            resolved_ipv4=ipv4_list,
            resolved_ipv6=ipv6_list,
            record_statuses=record_statuses,
            source=self.source_name,
            retrieved_at=now,
            error_message=error_message,
        )

    async def lookup_ptr(self, ip_address: str) -> list[str]:
        _ip, status, recs = await self._query_ptr_for_ip(ip_address)
        if status != IntelLookupStatus.SUCCESS:
            return []
        return [rec.value for rec in recs]

    async def _lookup_ip_ptr(
        self, ip_address: str, *, now: datetime
    ) -> DnsIntelligence:
        _ip, status, recs = await self._query_ptr_for_ip(ip_address)
        try:
            ip_obj = ipaddress.ip_address(ip_address)
        except ValueError:
            return DnsIntelligence(
                status=IntelLookupStatus.UNSUPPORTED,
                source=self.source_name,
                retrieved_at=now,
                error_message="Invalid IP address for PTR lookup.",
            )
        ipv4 = [str(ip_obj)] if ip_obj.version == 4 else []
        ipv6 = [str(ip_obj)] if ip_obj.version == 6 else []
        return DnsIntelligence(
            status=status,
            records=recs[: self._max_records],
            resolved_ipv4=ipv4,
            resolved_ipv6=ipv6,
            record_statuses={"PTR": status},
            source=self.source_name,
            retrieved_at=now,
            error_message=(
                "No PTR record found."
                if status == IntelLookupStatus.NO_RECORD
                else None
            ),
        )

    async def _query_ptr_for_ip(
        self, ip_address: str
    ) -> tuple[str, IntelLookupStatus, list[DnsRecord]]:
        try:
            reverse_name = ipaddress.ip_address(ip_address).reverse_pointer
        except ValueError:
            return ip_address, IntelLookupStatus.UNSUPPORTED, []
        _, status, recs = await self._query_record_type(reverse_name, "PTR")
        return ip_address, status, recs

    async def _query_record_type(
        self, name: str, rtype: DnsRecordType
    ) -> tuple[DnsRecordType, IntelLookupStatus, list[DnsRecord]]:
        response = await safe_http_get_json(
            self._resolver_url,
            timeout=self._timeout,
            headers={"accept": "application/dns-json"},
            params={"name": name, "type": rtype},
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            semaphore=self._semaphore,
            max_retries=1,
        )
        if not response.ok:
            if response.blocked_ssrf:
                return rtype, IntelLookupStatus.BLOCKED_SSRF, []
            if response.timed_out:
                return rtype, IntelLookupStatus.TIMEOUT, []
            return rtype, IntelLookupStatus.RESOLVER_ERROR, []

        payload = response.payload
        if not isinstance(payload, dict):
            return rtype, IntelLookupStatus.RESOLVER_ERROR, []

        rcode = payload.get("Status", 0)
        if rcode == 3:  # NXDOMAIN
            return rtype, IntelLookupStatus.NO_RECORD, []
        if rcode not in (0, None):
            return rtype, IntelLookupStatus.RESOLVER_ERROR, []

        raw_answers = payload.get("Answer")
        if not isinstance(raw_answers, list) or not raw_answers:
            return rtype, IntelLookupStatus.NO_RECORD, []

        parsed: list[DnsRecord] = []
        for item in raw_answers:
            if not isinstance(item, dict):
                continue
            item_type = _normalize_record_type(item.get("type"), rtype)
            if item_type != rtype:
                continue
            raw_data = item.get("data")
            if not isinstance(raw_data, str) or not raw_data.strip():
                continue
            ttl = item.get("TTL")
            safe_ttl = ttl if isinstance(ttl, int) and ttl >= 0 else None
            record_name = str(item.get("name") or name).rstrip(".") or name
            priority, value = _parse_record_value(rtype, raw_data)
            if not value:
                continue
            parsed.append(
                DnsRecord(
                    record_type=rtype,
                    name=record_name,
                    value=value,
                    ttl=safe_ttl,
                    priority=priority,
                )
            )
            if len(parsed) >= self._max_records:
                break

        if not parsed:
            return rtype, IntelLookupStatus.NO_RECORD, []
        return rtype, IntelLookupStatus.SUCCESS, parsed


def _normalize_record_type(
    raw_type: Any, expected: DnsRecordType
) -> DnsRecordType | None:
    if isinstance(raw_type, int):
        return _DNS_TYPE_CODES.get(raw_type)
    if isinstance(raw_type, str) and raw_type.upper() == expected:
        return expected
    return None


def _parse_record_value(
    rtype: DnsRecordType, raw_data: str
) -> tuple[int | None, str]:
    cleaned = raw_data.strip()
    if rtype == "TXT":
        return None, cleaned.strip('"')
    if rtype == "MX":
        parts = cleaned.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            return int(parts[0]), parts[1].rstrip(".")
        return None, cleaned.rstrip(".")
    if rtype in {"NS", "CNAME", "PTR"}:
        return None, cleaned.rstrip(".")
    return None, cleaned


def _aggregate_dns_status(
    *,
    successes: int,
    timeouts: int,
    errors: int,
    blocked: int = 0,
    total: int,
) -> IntelLookupStatus:
    if successes > 0 and (timeouts > 0 or errors > 0 or blocked > 0):
        return IntelLookupStatus.PARTIAL
    if successes > 0:
        return IntelLookupStatus.SUCCESS
    if blocked == total:
        return IntelLookupStatus.BLOCKED_SSRF
    if timeouts == total:
        return IntelLookupStatus.TIMEOUT
    if errors > 0 or timeouts > 0 or blocked > 0:
        return IntelLookupStatus.RESOLVER_ERROR
    return IntelLookupStatus.NO_RECORD
