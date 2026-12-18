import asyncio
import base64
import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx
from dotenv import load_dotenv

from core.models import ProviderResult, ProviderStatus, TargetType

BASE_URL = "https://www.virustotal.com/api/v3"
_PROVIDER_NAME = "VirusTotal"
_TARGET_TYPES = {"url", "domain", "ip"}


class VirusTotalError(Exception):
    pass


@dataclass(frozen=True)
class ProviderHttpResponse:
    result: ProviderResult
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    retryable: bool = False
    is_idempotent: bool = True


@dataclass(frozen=True)
class VtHashLookupResult:
    provider_status: ProviderStatus
    malicious: int | None = None
    suspicious: int | None = None
    harmless: int | None = None
    undetected: int | None = None
    last_analysis_date: datetime | None = None
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    error_message: str | None = None


def _optional_integer(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise VirusTotalError(f"VirusTotal returned an invalid {field} value.")
    return value


def _optional_nonnegative_integer(value: Any, field: str) -> int | None:
    number = _optional_integer(value, field)
    if number is not None and number < 0:
        raise VirusTotalError(f"VirusTotal returned an invalid {field} value.")
    return number


def _provider_error(
    target_type: TargetType,
    target: str,
    status: ProviderStatus,
    message: str,
) -> ProviderResult:
    return ProviderResult(
        provider_name=_PROVIDER_NAME,
        target=target,
        target_type=target_type,
        provider_status=status,
        error_message=message,
    )


def _normalize_report(
    payload: Any, target_type: TargetType, target: str
) -> ProviderResult:
    if not isinstance(payload, Mapping):
        raise VirusTotalError("VirusTotal returned an invalid response.")

    data = payload.get("data")
    if not isinstance(data, Mapping):
        raise VirusTotalError("VirusTotal returned an invalid response.")

    attributes = data.get("attributes")
    if not isinstance(attributes, Mapping):
        raise VirusTotalError("VirusTotal returned an invalid response.")

    raw_stats = attributes.get("last_analysis_stats")
    if raw_stats is not None and not isinstance(raw_stats, Mapping):
        raise VirusTotalError("VirusTotal returned invalid analysis statistics.")

    stats = raw_stats if isinstance(raw_stats, Mapping) else {}
    timestamp = _optional_nonnegative_integer(
        attributes.get("last_analysis_date"), "analysis timestamp"
    )
    analysis_date = None
    if timestamp is not None:
        try:
            analysis_date = datetime.fromtimestamp(timestamp, UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise VirusTotalError(
                "VirusTotal returned an invalid analysis timestamp."
            ) from exc

    return ProviderResult(
        provider_name=_PROVIDER_NAME,
        target=target,
        target_type=target_type,
        provider_status=ProviderStatus.SUCCESS,
        malicious=_optional_nonnegative_integer(
            stats.get("malicious"), "malicious"
        ),
        suspicious=_optional_nonnegative_integer(
            stats.get("suspicious"), "suspicious"
        ),
        harmless=_optional_nonnegative_integer(stats.get("harmless"), "harmless"),
        undetected=_optional_nonnegative_integer(
            stats.get("undetected"), "undetected"
        ),
        timeout=_optional_nonnegative_integer(stats.get("timeout"), "timeout"),
        reputation=_optional_integer(attributes.get("reputation"), "reputation"),
        last_analysis_date=analysis_date,
    )


class VirusTotalClient:
    provider_name = _PROVIDER_NAME

    def __init__(
        self,
        api_key: str | None,
        *,
        timeout: float = 20.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("VirusTotal timeout must be a positive number.")
        self._api_key = api_key.strip() if api_key else None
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

    @property
    def is_configured(self) -> bool:
        return bool(self._api_key)

    async def get_report(
        self, target_type: TargetType, target: str
    ) -> ProviderResult:
        response = await self.fetch_report(target_type, target)
        return response.result

    async def fetch_report(
        self, target_type: TargetType, target: str
    ) -> ProviderHttpResponse:
        if target_type not in _TARGET_TYPES:
            raise ValueError("Unsupported VirusTotal target type.")

        if not self._api_key:
            return ProviderHttpResponse(
                result=_provider_error(
                    target_type,
                    target,
                    ProviderStatus.NOT_CONFIGURED,
                    "VirusTotal API key is not configured.",
                ),
                retryable=False,
            )

        if target_type == "url":
            url_id = base64.urlsafe_b64encode(
                target.encode("utf-8")
            ).decode("ascii").rstrip("=")
            endpoint = f"{BASE_URL}/urls/{url_id}"
        elif target_type == "domain":
            endpoint = f"{BASE_URL}/domains/{quote(target, safe='')}"
        else:
            endpoint = f"{BASE_URL}/ip_addresses/{quote(target, safe='')}"

        headers = {
            "x-apikey": self._api_key,
            "accept": "application/json",
        }

        try:
            client = self._get_client()
            response = await client.get(endpoint, headers=headers)
        except httpx.TimeoutException:
            return ProviderHttpResponse(
                result=_provider_error(
                    target_type,
                    target,
                    ProviderStatus.TIMEOUT,
                    "VirusTotal request timed out.",
                ),
                retryable=True,
            )
        except httpx.RequestError:
            return ProviderHttpResponse(
                result=_provider_error(
                    target_type,
                    target,
                    ProviderStatus.ERROR,
                    "Unable to connect to VirusTotal.",
                ),
                retryable=True,
            )

        response_headers = {k: v for k, v in response.headers.items()}
        response_errors = {
            401: (
                ProviderStatus.UNAUTHORIZED,
                "Invalid VirusTotal API key.",
                False,
            ),
            403: (
                ProviderStatus.FORBIDDEN,
                "VirusTotal access denied.",
                False,
            ),
            404: (
                ProviderStatus.NOT_FOUND,
                "No existing VirusTotal report found for this target.",
                False,
            ),
            429: (
                ProviderStatus.RATE_LIMITED,
                "VirusTotal API quota exceeded. Try again later.",
                True,
            ),
        }
        error = response_errors.get(response.status_code)
        if error is not None:
            status, message, retryable = error
            return ProviderHttpResponse(
                result=_provider_error(target_type, target, status, message),
                status_code=response.status_code,
                headers=response_headers,
                retryable=retryable,
            )

        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code
            return ProviderHttpResponse(
                result=_provider_error(
                    target_type,
                    target,
                    ProviderStatus.ERROR,
                    f"VirusTotal returned HTTP {status_code}.",
                ),
                status_code=status_code,
                headers=response_headers,
                retryable=500 <= status_code < 600,
            )

        try:
            payload = response.json()
            return ProviderHttpResponse(
                result=_normalize_report(payload, target_type, target),
                status_code=response.status_code,
                headers=response_headers,
                retryable=False,
            )
        except (ValueError, TypeError, OverflowError, OSError, VirusTotalError):
            return ProviderHttpResponse(
                result=_provider_error(
                    target_type,
                    target,
                    ProviderStatus.ERROR,
                    "VirusTotal returned an invalid response.",
                ),
                status_code=response.status_code,
                headers=response_headers,
                retryable=False,
            )

    async def fetch_file_hash(self, sha256_hex: str) -> VtHashLookupResult:
        """Query VirusTotal /files/{sha256} by hash only (never uploads files)."""
        cleaned = sha256_hex.strip().lower()
        if len(cleaned) != 64 or any(c not in "0123456789abcdef" for c in cleaned):
            raise ValueError("Expected a 64-character lowercase SHA-256 hex digest.")

        if not self._api_key:
            return VtHashLookupResult(
                provider_status=ProviderStatus.NOT_CONFIGURED,
                error_message="VirusTotal API key is not configured.",
            )

        endpoint = f"{BASE_URL}/files/{cleaned}"
        headers = {
            "x-apikey": self._api_key,
            "accept": "application/json",
        }
        try:
            client = self._get_client()
            response = await client.get(endpoint, headers=headers)
        except httpx.TimeoutException:
            return VtHashLookupResult(
                provider_status=ProviderStatus.TIMEOUT,
                error_message="VirusTotal hash lookup timed out.",
            )
        except httpx.RequestError:
            return VtHashLookupResult(
                provider_status=ProviderStatus.ERROR,
                error_message="Unable to connect to VirusTotal.",
            )

        response_headers = {k: v for k, v in response.headers.items()}
        if response.status_code == 401:
            return VtHashLookupResult(
                provider_status=ProviderStatus.UNAUTHORIZED,
                status_code=401,
                headers=response_headers,
                error_message="Invalid VirusTotal API key.",
            )
        if response.status_code == 403:
            return VtHashLookupResult(
                provider_status=ProviderStatus.FORBIDDEN,
                status_code=403,
                headers=response_headers,
                error_message="VirusTotal access denied.",
            )
        if response.status_code == 404:
            return VtHashLookupResult(
                provider_status=ProviderStatus.NOT_FOUND,
                status_code=404,
                headers=response_headers,
                error_message="Hash is unknown to VirusTotal.",
            )
        if response.status_code == 429:
            return VtHashLookupResult(
                provider_status=ProviderStatus.RATE_LIMITED,
                status_code=429,
                headers=response_headers,
                error_message="VirusTotal API quota exceeded.",
            )
        if response.status_code >= 400:
            return VtHashLookupResult(
                provider_status=ProviderStatus.ERROR,
                status_code=response.status_code,
                headers=response_headers,
                error_message=f"VirusTotal returned HTTP {response.status_code}.",
            )

        try:
            payload = response.json()
            normalized = _normalize_report(payload, "domain", cleaned)
        except (ValueError, TypeError, OverflowError, OSError, VirusTotalError):
            return VtHashLookupResult(
                provider_status=ProviderStatus.ERROR,
                status_code=response.status_code,
                headers=response_headers,
                error_message="VirusTotal returned an invalid file report.",
            )
        return VtHashLookupResult(
            provider_status=ProviderStatus.SUCCESS,
            malicious=normalized.malicious,
            suspicious=normalized.suspicious,
            harmless=normalized.harmless,
            undetected=normalized.undetected,
            last_analysis_date=normalized.last_analysis_date,
            status_code=response.status_code,
            headers=response_headers,
        )


async def get_report(target_type: TargetType, target: str) -> ProviderResult:
    load_dotenv()
    client = VirusTotalClient(os.getenv("VIRUSTOTAL_API_KEY"))
    return await client.get_report(target_type, target)
