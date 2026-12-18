import asyncio
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from core.domain_intel.models import IntelLookupStatus, RdapIntelligence
from core.domain_intel.network import (
    HostnameValidator,
    resolve_host_ips_safely,
    safe_http_get_json,
)

_PRIVACY_MARKERS = (
    "redacted for privacy",
    "data redacted",
    "privacy",
    "whoisguard",
    "domains by proxy",
    "contact privacy",
    "statutory masking",
    "not disclosed",
)


class RdapIntelligenceClient:
    """Async RDAP domain registration client with privacy-redaction handling."""

    def __init__(
        self,
        base_url: str = "https://rdap.org",
        *,
        timeout: float = 8.0,
        max_concurrency: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
        hostname_validator: HostnameValidator | None = None,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._base_url = base_url.strip().rstrip("/")
        self._timeout = timeout
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._transport = transport
        self._hostname_validator = (
            hostname_validator
            if hostname_validator is not None
            else (resolve_host_ips_safely if transport is None else None)
        )
        self._wall_clock = wall_clock

    async def lookup_domain(self, domain: str) -> RdapIntelligence:
        now = self._wall_clock()
        url = f"{self._base_url}/domain/{quote(domain, safe='')}"
        response = await safe_http_get_json(
            url,
            timeout=self._timeout,
            headers={"accept": "application/rdap+json, application/json"},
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
            return RdapIntelligence(
                status=status,
                domain=domain,
                rdap_source=response.final_url or self._base_url,
                retrieved_at=now,
                error_message=response.error_message,
            )

        payload = response.payload
        if not isinstance(payload, Mapping):
            return RdapIntelligence(
                status=IntelLookupStatus.UNAVAILABLE,
                domain=domain,
                rdap_source=response.final_url or self._base_url,
                retrieved_at=now,
                error_message="RDAP returned an invalid payload.",
            )

        return _parse_rdap_domain(
            payload,
            fallback_domain=domain,
            source_url=response.final_url or self._base_url,
            retrieved_at=now,
        )


def _parse_rdap_domain(
    payload: Mapping[str, Any],
    *,
    fallback_domain: str,
    source_url: str,
    retrieved_at: datetime,
) -> RdapIntelligence:
    domain_name = str(payload.get("ldhName") or fallback_domain).lower()
    raw_statuses = payload.get("status")
    domain_status = (
        [str(s).strip() for s in raw_statuses if isinstance(s, str) and s.strip()]
        if isinstance(raw_statuses, list)
        else []
    )

    nameservers: list[str] = []
    raw_ns = payload.get("nameservers")
    if isinstance(raw_ns, list):
        for item in raw_ns:
            if isinstance(item, Mapping) and isinstance(item.get("ldhName"), str):
                ns = item["ldhName"].strip().rstrip(".").lower()
                if ns and ns not in nameservers:
                    nameservers.append(ns)

    reg_date = None
    upd_date = None
    exp_date = None
    raw_events = payload.get("events")
    if isinstance(raw_events, list):
        for event in raw_events:
            if not isinstance(event, Mapping):
                continue
            action = str(event.get("eventAction") or "").lower()
            dt = _parse_iso_dt(event.get("eventDate"))
            if dt is None:
                continue
            if action == "registration":
                reg_date = dt
            elif action in {"last changed", "last update of rdap database"} and upd_date is None:
                upd_date = dt
            elif action == "expiration":
                exp_date = dt

    registrar, registrant, privacy_protected = _parse_entities(
        payload.get("entities")
    )
    if any("redacted" in s.lower() for s in domain_status):
        privacy_protected = True

    return RdapIntelligence(
        status=IntelLookupStatus.SUCCESS,
        domain=domain_name,
        registrar=registrar,
        registration_date=reg_date,
        updated_date=upd_date,
        expiration_date=exp_date,
        domain_status=domain_status,
        nameservers=nameservers,
        registrant=registrant,
        privacy_protected=privacy_protected,
        rdap_source=source_url,
        retrieved_at=retrieved_at,
    )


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


def _parse_entities(
    entities: Any,
) -> tuple[str | None, str | None, bool]:
    registrar: str | None = None
    registrant: str | None = None
    privacy_protected = False

    if not isinstance(entities, list):
        return registrar, registrant, privacy_protected

    for entity in entities:
        if not isinstance(entity, Mapping):
            continue
        roles = entity.get("roles")
        role_set = (
            {str(r).lower() for r in roles if isinstance(r, str)}
            if isinstance(roles, list)
            else set()
        )
        remarks = entity.get("remarks")
        if isinstance(remarks, list):
            for remark in remarks:
                if isinstance(remark, Mapping):
                    text = " ".join(
                        str(remark.get("title") or "")
                        + " "
                        + " ".join(
                            str(d) for d in (remark.get("description") or [])
                        )
                    ).lower()
                    if any(marker in text for marker in _PRIVACY_MARKERS):
                        privacy_protected = True

        fn_name = _extract_vcard_fn(entity.get("vcardArray"))
        if "registrar" in role_set and fn_name and registrar is None:
            registrar = fn_name
        if "registrant" in role_set:
            if fn_name:
                if any(marker in fn_name.lower() for marker in _PRIVACY_MARKERS):
                    privacy_protected = True
                else:
                    registrant = fn_name
            else:
                privacy_protected = True

    return registrar, registrant, privacy_protected


def _extract_vcard_fn(vcard: Any) -> str | None:
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    props = vcard[1]
    if not isinstance(props, list):
        return None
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
