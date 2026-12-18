import asyncio
import ipaddress
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from core.domain_intel.models import IntelLookupStatus, IpIntelligence
from core.domain_intel.network import (
    HostnameValidator,
    classify_ip_type,
    resolve_host_ips_safely,
    safe_http_get_json,
)


class IpIntelligenceClient:
    """Async IP/ASN/ownership enrichment client with SSRF protection."""

    def __init__(
        self,
        api_url: str = "https://rdap.org/ip",
        *,
        api_key: str | None = None,
        timeout: float = 6.0,
        max_concurrency: int = 4,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._api_url = api_url.strip().rstrip("/")
        self._api_key = api_key.strip() if api_key else None
        self._timeout = timeout
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def lookup_ip(
        self,
        ip_address: str,
        *,
        reverse_dns: list[str] | None = None,
    ) -> IpIntelligence:
        now = self._wall_clock()
        ip_obj = ipaddress.ip_address(ip_address.strip())
        canonical = str(ip_obj)
        ip_version = 4 if ip_obj.version == 4 else 6
        ip_type = classify_ip_type(canonical)

        if ip_type != "public":
            return IpIntelligence(
                ip_address=canonical,
                ip_version=ip_version,  # type: ignore[arg-type]
                ip_type=ip_type,
                reverse_dns=reverse_dns or [],
                status=IntelLookupStatus.BLOCKED_SSRF,
                source="IP-Policy",
                retrieved_at=now,
                error_message=(
                    f"External enrichment skipped for {ip_type} IP address."
                ),
            )

        url = f"{self._api_url}/{quote(canonical, safe='')}"
        headers = {"accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        response = await safe_http_get_json(
            url,
            timeout=self._timeout,
            headers=headers,
            transport=self._transport,
            hostname_validator=self._hostname_validator,
            semaphore=self._semaphore,
            max_redirects=2,
            max_retries=1,
        )

        if not response.ok:
            status = (
                IntelLookupStatus.TIMEOUT
                if response.timed_out
                else (
                    IntelLookupStatus.RATE_LIMITED
                    if response.rate_limited
                    else (
                        IntelLookupStatus.NOT_FOUND
                        if response.status_code == 404
                        else (
                            IntelLookupStatus.BLOCKED_SSRF
                            if response.blocked_ssrf
                            else IntelLookupStatus.UNAVAILABLE
                        )
                    )
                )
            )
            return IpIntelligence(
                ip_address=canonical,
                ip_version=ip_version,  # type: ignore[arg-type]
                ip_type=ip_type,
                reverse_dns=reverse_dns or [],
                status=status,
                source=response.final_url or self._api_url,
                retrieved_at=now,
                error_message=response.error_message,
            )

        payload = response.payload
        if not isinstance(payload, Mapping):
            return IpIntelligence(
                ip_address=canonical,
                ip_version=ip_version,  # type: ignore[arg-type]
                ip_type=ip_type,
                reverse_dns=reverse_dns or [],
                status=IntelLookupStatus.UNAVAILABLE,
                source=response.final_url or self._api_url,
                retrieved_at=now,
                error_message="IP provider returned an invalid payload.",
            )

        parsed = _normalize_ip_payload(payload)
        return IpIntelligence(
            ip_address=canonical,
            ip_version=ip_version,  # type: ignore[arg-type]
            ip_type=ip_type,
            asn=parsed["asn"],
            as_org=parsed["as_org"],
            network_prefix=parsed["network_prefix"],
            isp_org=parsed["isp_org"],
            country=parsed["country"],
            region=parsed["region"],
            latitude=parsed["latitude"],
            longitude=parsed["longitude"],
            reverse_dns=reverse_dns or [],
            status=IntelLookupStatus.SUCCESS,
            source=response.final_url or self._api_url,
            retrieved_at=now,
        )


def _normalize_ip_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    # Support both RIR RDAP IP payloads and structured IP enrichment APIs.
    asn: str | None = None
    as_org: str | None = None
    isp_org: str | None = None
    network_prefix: str | None = None
    country: str | None = None
    region: str | None = None
    latitude: float | None = None
    longitude: float | None = None

    connection = payload.get("connection")
    if isinstance(connection, Mapping):
        if connection.get("asn") is not None:
            asn = f"AS{str(connection['asn']).lstrip('ASas')}"
        as_org = _opt_str(connection.get("org"))
        isp_org = _opt_str(connection.get("isp")) or as_org

    if asn is None and payload.get("asn") is not None:
        raw_asn = str(payload["asn"]).strip()
        asn = (
            raw_asn
            if raw_asn.upper().startswith("AS")
            else f"AS{raw_asn}"
        )
    if asn is None:
        origin_as = payload.get("arin_originas0_originautnums")
        if isinstance(origin_as, list) and origin_as:
            asn = f"AS{str(origin_as[0]).lstrip('ASas')}"

    as_org = as_org or _opt_str(payload.get("org")) or _opt_str(payload.get("as_org"))
    isp_org = isp_org or _opt_str(payload.get("isp")) or _opt_str(payload.get("name")) or as_org

    cidr_list = payload.get("cidr0_cidrs")
    if isinstance(cidr_list, list) and cidr_list:
        first_cidr = cidr_list[0]
        if isinstance(first_cidr, Mapping):
            prefix = first_cidr.get("v4prefix") or first_cidr.get("v6prefix")
            length = first_cidr.get("length")
            if prefix and length is not None:
                network_prefix = f"{prefix}/{length}"
    if network_prefix is None:
        network_prefix = _opt_str(payload.get("network")) or _opt_str(
            payload.get("handle")
        )
        if network_prefix is None and payload.get("startAddress") and payload.get("endAddress"):
            network_prefix = f"{payload['startAddress']} - {payload['endAddress']}"

    if as_org is None:
        as_org = _extract_rdap_org_name(payload.get("entities"))
        isp_org = isp_org or as_org

    country = _opt_str(payload.get("country")) or _opt_str(payload.get("country_code"))
    region = _opt_str(payload.get("region")) or _opt_str(payload.get("city"))
    lat_val = payload.get("latitude")
    lon_val = payload.get("longitude")
    if isinstance(lat_val, (int, float)) and not isinstance(lat_val, bool):
        latitude = float(lat_val)
    if isinstance(lon_val, (int, float)) and not isinstance(lon_val, bool):
        longitude = float(lon_val)

    return {
        "asn": asn,
        "as_org": as_org,
        "network_prefix": network_prefix,
        "isp_org": isp_org,
        "country": country,
        "region": region,
        "latitude": latitude,
        "longitude": longitude,
    }


def _opt_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _extract_rdap_org_name(entities: Any) -> str | None:
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, Mapping):
            continue
        vcard = entity.get("vcardArray")
        if not isinstance(vcard, list) or len(vcard) < 2:
            continue
        props = vcard[1]
        if not isinstance(props, list):
            continue
        for prop in props:
            if (
                isinstance(prop, list)
                and len(prop) >= 4
                and prop[0] == "fn"
                and isinstance(prop[3], str)
                and prop[3].strip()
            ):
                return prop[3].strip()
    return None
