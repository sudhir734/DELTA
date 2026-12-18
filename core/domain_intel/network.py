import asyncio
import ipaddress
import random
import socket
import ssl
import zlib
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx
from httpcore._backends.anyio import AnyIOBackend
from httpcore._backends.base import (
    SOCKET_OPTION,
    AsyncNetworkBackend,
    AsyncNetworkStream,
)

from backend.security import (
    is_restricted_hostname_value,
    is_restricted_ip_address,
)
from bot.detector import TargetResult, detect_target
from core.quota import parse_retry_after

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_DEFAULT_MAX_RESPONSE_BYTES = 524_288
_BLOCKED_DOWNLOAD_EXTENSIONS = (
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".exe",
    ".dll",
    ".bin",
    ".iso",
    ".dmg",
    ".pkg",
    ".msi",
    ".deb",
    ".rpm",
    ".apk",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".svg",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".webm",
)
_BLOCKED_MIME_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-bzip2",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "application/octet-stream",
    "application/pdf",
    "application/x-executable",
    "application/x-msdownload",
    "application/msword",
    "application/vnd.ms-",
    "application/vnd.openxmlformats",
)

HostnameValidator = Callable[[str], Awaitable[list[str]]]


class SsrfBlockedError(ValueError):
    """Raised when a target or redirect resolves to a restricted address."""


class ResponseTooLargeError(ValueError):
    """Raised when an upstream intelligence response exceeds MAX_RESPONSE_BYTES."""


class RedirectBlockedError(ValueError):
    """Raised when redirect chain loops, lacks Location, or exceeds limit."""


class BinaryDownloadBlockedError(ValueError):
    """Raised when a URL or response looks like an archive or binary download."""


def is_download_blocked_url(url: str) -> bool:
    """Return True if a URL path ends in a blocked archive or binary file extension."""
    path = urlsplit(url.strip()).path.lower()
    return any(path.endswith(ext) for ext in _BLOCKED_DOWNLOAD_EXTENSIONS)


def is_restricted_ip(
    value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if IP is loopback, private, link-local, multicast, reserved, or CGNAT."""
    return is_restricted_ip_address(value)


def classify_ip_type(value: str) -> Literal["public", "private", "reserved"]:
    ip = ipaddress.ip_address(value.strip())
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return "private"
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified or (
        isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK
    ):
        return "reserved"
    return "public"


def is_restricted_hostname(hostname: str) -> bool:
    return is_restricted_hostname_value(hostname)


def validate_intel_target(raw_target: str) -> TargetResult:
    """Validate URL, domain, or IP target and block restricted/SSRF destinations."""
    detected = detect_target(raw_target)
    if not detected["valid"]:
        raise ValueError(
            "Invalid target. Provide a valid public URL, domain, or IP address."
        )

    if detected["type"] == "ip":
        if is_restricted_ip(detected["value"]):
            raise SsrfBlockedError(
                "Target points to a non-public or restricted IP address."
            )
        return detected

    hostname = detected.get("domain", "")
    if is_restricted_hostname(hostname):
        raise SsrfBlockedError(
            "Target points to a non-public or restricted hostname."
        )
    return detected


async def resolve_host_ips_safely(hostname: str) -> list[str]:
    """Resolve hostname via OS resolver and verify none are restricted IPs."""
    if is_restricted_hostname(hostname):
        raise SsrfBlockedError(
            "Destination hostname is non-public or restricted."
        )

    def _lookup() -> list[str]:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        seen: list[str] = []
        for info in infos:
            raw_ip = str(info[4][0]).split("%", 1)[0]
            canonical = str(ipaddress.ip_address(raw_ip))
            if canonical not in seen:
                seen.append(canonical)
        return seen

    try:
        ips = await asyncio.to_thread(_lookup)
    except OSError as exc:
        raise httpx.ConnectError(
            f"DNS resolution failed for outbound host ({type(exc).__name__})."
        ) from exc
    if not ips:
        raise SsrfBlockedError(
            "Destination hostname did not resolve to any IP address."
        )
    for ip_str in ips:
        if is_restricted_ip(ip_str):
            raise SsrfBlockedError(
                "Destination resolved to a non-public or restricted IP address."
            )
    return ips


class _SsrfSafeNetworkBackend(AsyncNetworkBackend):
    """Resolve and validate host IPs once per TCP connect to eliminate DNS rebinding."""

    def __init__(
        self,
        hostname_validator: HostnameValidator = resolve_host_ips_safely,
        *,
        delegate: AsyncNetworkBackend | None = None,
    ) -> None:
        self._validator = hostname_validator
        self._delegate = delegate or AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        if is_restricted_hostname(host):
            raise SsrfBlockedError(
                "Outbound destination host is non-public or restricted."
            )

        cleaned = host.strip().strip("[]")
        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError:
            validated_ips = await self._validator(cleaned)
        else:
            if is_restricted_ip(ip_obj):
                raise SsrfBlockedError(
                    "Outbound destination IP is non-public or restricted."
                )
            validated_ips = [str(ip_obj)]

        if not validated_ips:
            raise SsrfBlockedError(
                "Outbound destination resolved to no usable IP addresses."
            )
        for candidate in validated_ips:
            if is_restricted_ip(candidate):
                raise SsrfBlockedError(
                    "Outbound destination resolved to a non-public or restricted IP."
                )

        last_exc: Exception | None = None
        for validated_ip in validated_ips:
            try:
                return await self._delegate.connect_tcp(
                    host=validated_ip,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise httpcore.ConnectError("Unable to connect to validated destination IP.")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        raise SsrfBlockedError(
            "Unix domain sockets are not permitted for outbound intelligence."
        )

    async def sleep(self, seconds: float) -> None:
        await self._delegate.sleep(seconds)


class _PinnedSsrfTransport(httpx.AsyncHTTPTransport):
    """HTTPX transport bound to an SSRF-validated, IP-pinning network backend."""

    def __init__(
        self,
        hostname_validator: HostnameValidator = resolve_host_ips_safely,
        *,
        backend_delegate: AsyncNetworkBackend | None = None,
        max_keepalive_connections: int = 0,
    ) -> None:
        ssl_context = ssl.create_default_context()
        ssl_context.verify_mode = ssl.CERT_REQUIRED
        ssl_context.check_hostname = True
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=10,
            max_keepalive_connections=max_keepalive_connections,
            keepalive_expiry=5.0,
            http1=True,
            http2=False,
            network_backend=_SsrfSafeNetworkBackend(
                hostname_validator,
                delegate=backend_delegate,
            ),
        )


def validate_outbound_https_url(url: str) -> str:
    """Ensure an outbound provider/redirect URL uses HTTPS and non-restricted host."""
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise SsrfBlockedError("Outbound provider requests must use HTTPS.")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("Embedded credentials in URLs are not allowed.")
    hostname = parsed.hostname or ""
    if is_restricted_hostname(hostname):
        raise SsrfBlockedError(
            "Outbound provider host points to a restricted address."
        )
    return url.strip()


_SAFE_RATE_LIMIT_HEADER_NAMES = frozenset(
    {
        "retry-after",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
    }
)


def _extract_rate_limit_headers(headers: Mapping[str, str] | Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        low = str(k).lower()
        if low in _SAFE_RATE_LIMIT_HEADER_NAMES:
            out[low] = str(v)[:128]
    return out


@dataclass(frozen=True)
class SafeHttpJsonResult:
    ok: bool
    status_code: int | None
    payload: Any = None
    final_url: str | None = None
    timed_out: bool = False
    rate_limited: bool = False
    blocked_ssrf: bool = False
    error_message: str | None = None
    rate_limit_headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SafeHttpTextResult:
    ok: bool
    status_code: int | None
    text: str | None = None
    content_type: str | None = None
    final_url: str | None = None
    timed_out: bool = False
    rate_limited: bool = False
    blocked_ssrf: bool = False
    blocked_download: bool = False
    error_message: str | None = None


@dataclass(frozen=True)
class _SafeHttpFetchOutcome:
    response: httpx.Response | None
    status_code: int | None = None
    final_url: str | None = None
    timed_out: bool = False
    rate_limited: bool = False
    blocked_ssrf: bool = False
    blocked_download: bool = False
    error_message: str | None = None
    rate_limit_headers: dict[str, str] = field(default_factory=dict)


async def _safe_http_get_response(
    url: str,
    *,
    timeout: float,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    max_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    max_redirects: int = 2,
    max_retries: int = 1,
    retry_base_delay: float = 0.4,
    retry_max_delay: float = 3.0,
    semaphore: asyncio.Semaphore | None = None,
    hostname_validator: Callable[[str], Awaitable[list[str]]] | None = None,
    block_binary_downloads: bool = False,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    jitter: Callable[[float, float], float] = random.uniform,
) -> _SafeHttpFetchOutcome:
    """Shared SSRF-pinned, redirect-validated, retry-bounded HTTP GET executor."""
    try:
        current_url = validate_outbound_https_url(url)
    except SsrfBlockedError as exc:
        return _SafeHttpFetchOutcome(
            response=None,
            blocked_ssrf=True,
            error_message=str(exc),
        )
    if block_binary_downloads and is_download_blocked_url(current_url):
        return _SafeHttpFetchOutcome(
            response=None,
            blocked_download=True,
            error_message="Archive or binary URL download is blocked.",
        )

    attempt = 0
    while True:
        req_params = params if attempt == 0 else None
        try:
            response = await _execute_redirect_safe_get(
                current_url,
                timeout=timeout,
                headers=headers,
                params=req_params,
                transport=transport,
                max_bytes=max_bytes,
                max_redirects=max_redirects,
                semaphore=semaphore,
                hostname_validator=hostname_validator,
                block_binary_downloads=block_binary_downloads,
            )
        except SsrfBlockedError as exc:
            return _SafeHttpFetchOutcome(
                response=None,
                blocked_ssrf=True,
                error_message=str(exc),
            )
        except BinaryDownloadBlockedError as exc:
            return _SafeHttpFetchOutcome(
                response=None,
                blocked_download=True,
                error_message=str(exc),
            )
        except (ResponseTooLargeError, RedirectBlockedError) as exc:
            return _SafeHttpFetchOutcome(
                response=None,
                error_message=str(exc),
            )
        except httpx.TimeoutException:
            if attempt < max_retries:
                await sleep(
                    _backoff(attempt, retry_base_delay, retry_max_delay, None, jitter)
                )
                attempt += 1
                continue
            return _SafeHttpFetchOutcome(
                response=None,
                timed_out=True,
                error_message="Provider request timed out.",
            )
        except httpx.RequestError:
            if attempt < max_retries:
                await sleep(
                    _backoff(attempt, retry_base_delay, retry_max_delay, None, jitter)
                )
                attempt += 1
                continue
            return _SafeHttpFetchOutcome(
                response=None,
                error_message="Provider connection failed.",
            )

        status_code = response.status_code
        rl_headers = _extract_rate_limit_headers(response.headers)
        retry_after = parse_retry_after(rl_headers.get("retry-after"))
        if status_code == 429:
            if (
                attempt < max_retries
                and retry_after is not None
                and retry_after <= retry_max_delay
            ):
                await sleep(
                    _backoff(
                        attempt, retry_base_delay, retry_max_delay, retry_after, jitter
                    )
                )
                attempt += 1
                continue
            return _SafeHttpFetchOutcome(
                response=None,
                status_code=429,
                final_url=str(response.url),
                rate_limited=True,
                error_message="Provider rate limit exceeded.",
                rate_limit_headers=rl_headers,
            )

        if 500 <= status_code < 600:
            if attempt < max_retries:
                await sleep(
                    _backoff(attempt, retry_base_delay, retry_max_delay, None, jitter)
                )
                attempt += 1
                continue
            return _SafeHttpFetchOutcome(
                response=None,
                status_code=status_code,
                final_url=str(response.url),
                error_message=f"Provider returned HTTP {status_code}.",
                rate_limit_headers=rl_headers,
            )

        if status_code >= 400:
            is_403_rl = (
                status_code == 403
                and rl_headers.get("x-ratelimit-remaining", "").strip() == "0"
            )
            return _SafeHttpFetchOutcome(
                response=None,
                status_code=status_code,
                final_url=str(response.url),
                rate_limited=is_403_rl,
                error_message=(
                    "Provider rate limit exceeded."
                    if is_403_rl
                    else f"Provider returned HTTP {status_code}."
                ),
                rate_limit_headers=rl_headers,
            )
        if 300 <= status_code < 400:
            return _SafeHttpFetchOutcome(
                response=None,
                status_code=status_code,
                final_url=str(response.url),
                error_message=f"Provider returned unexpected HTTP {status_code} redirect.",
            )
        return _SafeHttpFetchOutcome(
            response=response,
            status_code=status_code,
            final_url=str(response.url),
        )


async def safe_http_get_json(
    url: str,
    *,
    timeout: float,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    max_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    max_redirects: int = 2,
    max_retries: int = 1,
    retry_base_delay: float = 0.4,
    retry_max_delay: float = 3.0,
    semaphore: asyncio.Semaphore | None = None,
    hostname_validator: Callable[[str], Awaitable[list[str]]] | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    jitter: Callable[[float, float], float] = random.uniform,
) -> SafeHttpJsonResult:
    """Perform a verified, redirect-checked, size-bounded GET JSON request."""
    outcome = await _safe_http_get_response(
        url,
        timeout=timeout,
        headers=headers,
        params=params,
        transport=transport,
        max_bytes=max_bytes,
        max_redirects=max_redirects,
        max_retries=max_retries,
        retry_base_delay=retry_base_delay,
        retry_max_delay=retry_max_delay,
        semaphore=semaphore,
        hostname_validator=hostname_validator,
        sleep=sleep,
        jitter=jitter,
    )
    if outcome.response is None:
        return SafeHttpJsonResult(
            ok=False,
            status_code=outcome.status_code,
            final_url=outcome.final_url,
            timed_out=outcome.timed_out,
            rate_limited=outcome.rate_limited,
            blocked_ssrf=outcome.blocked_ssrf,
            error_message=outcome.error_message,
            rate_limit_headers=outcome.rate_limit_headers,
        )

    try:
        payload = outcome.response.json()
    except ValueError:
        return SafeHttpJsonResult(
            ok=False,
            status_code=outcome.status_code,
            final_url=outcome.final_url,
            error_message="Provider returned invalid JSON.",
        )

    return SafeHttpJsonResult(
        ok=True,
        status_code=outcome.status_code,
        payload=payload,
        final_url=outcome.final_url,
    )


async def safe_http_get_text(
    url: str,
    *,
    timeout: float,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    max_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
    max_redirects: int = 2,
    max_retries: int = 1,
    retry_base_delay: float = 0.4,
    retry_max_delay: float = 3.0,
    semaphore: asyncio.Semaphore | None = None,
    hostname_validator: Callable[[str], Awaitable[list[str]]] | None = None,
    block_binary_downloads: bool = True,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    jitter: Callable[[float, float], float] = random.uniform,
) -> SafeHttpTextResult:
    """Perform a verified, redirect-checked, anti-download GET text request."""
    outcome = await _safe_http_get_response(
        url,
        timeout=timeout,
        headers=headers,
        params=params,
        transport=transport,
        max_bytes=max_bytes,
        max_redirects=max_redirects,
        max_retries=max_retries,
        retry_base_delay=retry_base_delay,
        retry_max_delay=retry_max_delay,
        semaphore=semaphore,
        hostname_validator=hostname_validator,
        block_binary_downloads=block_binary_downloads,
        sleep=sleep,
        jitter=jitter,
    )
    if outcome.response is None:
        return SafeHttpTextResult(
            ok=False,
            status_code=outcome.status_code,
            final_url=outcome.final_url,
            timed_out=outcome.timed_out,
            rate_limited=outcome.rate_limited,
            blocked_ssrf=outcome.blocked_ssrf,
            blocked_download=outcome.blocked_download,
            error_message=outcome.error_message,
        )

    content_type = outcome.response.headers.get("content-type")
    return SafeHttpTextResult(
        ok=True,
        status_code=outcome.status_code,
        text=outcome.response.text,
        content_type=content_type,
        final_url=outcome.final_url,
    )


def _backoff(
    attempt: int,
    base_delay: float,
    max_delay: float,
    retry_after: float | None,
    jitter: Callable[[float, float], float],
) -> float:
    exp = min(max_delay, base_delay * (2**attempt))
    half = exp * 0.5
    delay = half + jitter(0.0, exp - half)
    if retry_after is not None and retry_after > 0:
        return max(delay, min(retry_after, max_delay))
    return delay


async def _execute_redirect_safe_get(
    url: str,
    *,
    timeout: float,
    headers: Mapping[str, str] | None,
    params: Mapping[str, str] | None,
    transport: httpx.AsyncBaseTransport | None,
    max_bytes: int,
    max_redirects: int,
    semaphore: asyncio.Semaphore | None,
    hostname_validator: HostnameValidator | None,
    block_binary_downloads: bool = False,
) -> httpx.Response:
    current = url
    current_params = params
    visited_urls: set[str] = set()
    for hop in range(max_redirects + 1):
        current = validate_outbound_https_url(current)
        if current in visited_urls:
            raise RedirectBlockedError("Provider returned a redirect loop.")
        visited_urls.add(current)
        if block_binary_downloads and is_download_blocked_url(current):
            raise BinaryDownloadBlockedError(
                "Archive or binary URL download is blocked."
            )
        if hostname_validator is not None and transport is not None:
            host = urlsplit(current).hostname or ""
            await hostname_validator(host)

        async def _once(
            req_url: str = current,
            req_params: Mapping[str, str] | None = (
                current_params if hop == 0 else None
            ),
        ) -> httpx.Response:
            effective_transport = (
                transport
                if transport is not None
                else _PinnedSsrfTransport(
                    hostname_validator or resolve_host_ips_safely
                )
            )
            req_headers = dict(headers or {})
            req_headers.setdefault("accept-encoding", "identity")
            async with (
                httpx.AsyncClient(
                    timeout=timeout,
                    transport=effective_transport,
                    follow_redirects=False,
                    trust_env=False,
                    verify=True,
                ) as client,
                client.stream(
                    "GET",
                    req_url,
                    headers=req_headers,
                    params=req_params,
                ) as stream,
            ):
                if block_binary_downloads:
                    disposition = (
                        stream.headers.get("content-disposition") or ""
                    ).lower()
                    if "attachment" in disposition:
                        raise BinaryDownloadBlockedError(
                            "File attachment downloads are blocked."
                        )
                    ctype = (
                        (stream.headers.get("content-type") or "")
                        .split(";", 1)[0]
                        .strip()
                        .lower()
                    )
                    if ctype and any(
                        ctype.startswith(prefix) for prefix in _BLOCKED_MIME_PREFIXES
                    ):
                        raise BinaryDownloadBlockedError(
                            f"Blocked binary content type ({ctype})."
                        )
                content_length = stream.headers.get("content-length")
                if content_length is not None:
                    try:
                        if int(content_length) > max_bytes:
                            raise ResponseTooLargeError(
                                "Provider response exceeds size limit."
                            )
                    except ValueError:
                        pass

                content_encoding = (
                    (stream.headers.get("content-encoding") or "")
                    .strip()
                    .lower()
                )

                async def _iter_wire_chunks():
                    if hasattr(stream, "_content") or stream.is_stream_consumed:
                        raw_body = stream.content
                        for pos in range(0, len(raw_body), 16_384):
                            yield raw_body[pos : pos + 16_384]
                    else:
                        async for wire_chunk in stream.aiter_raw():
                            yield wire_chunk

                if content_encoding in {"", "identity"}:
                    chunks: list[bytes] = []
                    total = 0
                    async for raw_chunk in _iter_wire_chunks():
                        total += len(raw_chunk)
                        if total > max_bytes:
                            raise ResponseTooLargeError(
                                "Provider response exceeds size limit."
                            )
                        chunks.append(raw_chunk)
                    body = b"".join(chunks)
                elif content_encoding in {"gzip", "x-gzip", "deflate"}:
                    wbits = (
                        16 + zlib.MAX_WBITS
                        if "gzip" in content_encoding
                        else zlib.MAX_WBITS
                    )
                    decompressor = zlib.decompressobj(wbits)
                    raw_total = 0
                    decoded_total = 0
                    decoded_chunks: list[bytes] = []
                    async for raw_chunk in _iter_wire_chunks():
                        raw_total += len(raw_chunk)
                        if raw_total > max_bytes:
                            raise ResponseTooLargeError(
                                "Compressed provider response exceeds size limit."
                            )
                        remaining = max_bytes - decoded_total
                        try:
                            out = decompressor.decompress(raw_chunk, remaining + 1)
                        except zlib.error as exc:
                            raise ResponseTooLargeError(
                                "Invalid compressed provider response."
                            ) from exc
                        decoded_total += len(out)
                        if decoded_total > max_bytes or decompressor.unconsumed_tail:
                            raise ResponseTooLargeError(
                                "Decompressed provider response exceeds size limit."
                            )
                        if out:
                            decoded_chunks.append(out)
                    tail = decompressor.flush(max_bytes - decoded_total + 1)
                    decoded_total += len(tail)
                    if decoded_total > max_bytes:
                        raise ResponseTooLargeError(
                            "Decompressed provider response exceeds size limit."
                        )
                    if tail:
                        decoded_chunks.append(tail)
                    body = b"".join(decoded_chunks)
                else:
                    raise ResponseTooLargeError(
                        f"Unsupported compressed content encoding ({content_encoding})."
                    )

                safe_headers = {
                    k: v
                    for k, v in stream.headers.items()
                    if k.lower() != "content-encoding"
                }
                return httpx.Response(
                    status_code=stream.status_code,
                    headers=safe_headers,
                    content=body,
                    request=stream.request,
                )

        if semaphore is not None:
            async with semaphore:
                response = await _once()
        else:
            response = await _once()

        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("location")
            if not location:
                raise RedirectBlockedError(
                    "Provider returned redirect without a Location header."
                )
            if hop >= max_redirects:
                raise RedirectBlockedError("Exceeded safe redirect limit.")
            current = validate_outbound_https_url(urljoin(current, location))
            if current in visited_urls:
                raise RedirectBlockedError("Provider returned a redirect loop.")
            current_params = None
            continue
        return response

    raise RedirectBlockedError("Exceeded safe redirect limit.")
