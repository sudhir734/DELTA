import hashlib
import ipaddress
import logging
from datetime import UTC, datetime, time
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from bot.detector import TargetResult, detect_target
from core.models import SecurityEvent, SecurityEventType

logger = logging.getLogger(__name__)

_RESTRICTED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
})
_RESTRICTED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def is_restricted_ip_address(
    value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if IP is loopback, private, link-local, multicast, reserved, or CGNAT."""
    ip = (
        ipaddress.ip_address(value.strip())
        if isinstance(value, str)
        else value
    )
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK


def _is_restricted_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return is_restricted_ip_address(ip)


def is_restricted_hostname_value(hostname: str) -> bool:
    """Return True if hostname is empty, local/internal, zoned, or a restricted IP literal."""
    lowered = hostname.strip().strip("[]").rstrip(".").lower()
    if not lowered or "%" in lowered:
        return True
    if lowered in _RESTRICTED_HOSTNAMES or any(
        lowered.endswith(suffix) for suffix in _RESTRICTED_SUFFIXES
    ):
        return True
    try:
        return is_restricted_ip_address(lowered)
    except ValueError:
        return False


def validate_api_target(raw_target: str) -> TargetResult:
    """Validate and apply SSRF restrictions to user-supplied API scan targets."""
    result = detect_target(raw_target)
    if not result["valid"]:
        raise ValueError(
            "Invalid target. Provide a valid public URL, domain, or IP address."
        )

    if result["type"] == "ip":
        ip = ipaddress.ip_address(result["value"])
        if _is_restricted_ip(ip):
            raise ValueError(
                "Target points to a non-public or restricted IP address."
            )
        return result

    hostname = result.get("domain", "").lower()
    if result["type"] == "url" and not hostname:
        parsed = urlsplit(result["value"])
        hostname = (parsed.hostname or "").lower()

    if hostname in _RESTRICTED_HOSTNAMES or any(
        hostname.endswith(suffix) for suffix in _RESTRICTED_SUFFIXES
    ):
        raise ValueError(
            "Target points to a non-public or restricted hostname."
        )

    try:
        host_ip = ipaddress.ip_address(hostname)
    except ValueError:
        return result

    if _is_restricted_ip(host_ip):
        raise ValueError(
            "Target points to a non-public or restricted IP address."
        )
    return result


class _RequestTooLargeError(Exception):
    pass


class RequestSizeLimitMiddleware:
    """Enforce a strict maximum HTTP request body size."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        if max_bytes < 1:
            raise ValueError("max_bytes must be a positive integer.")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(
        self, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers") or ())
        raw_length = headers.get(b"content-length")
        if raw_length is not None:
            try:
                content_length = int(raw_length.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                response = JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )
                await response(scope, receive, send)
                return
            if content_length > self.max_bytes:
                response = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "Request payload exceeds size limit."},
                )
                await response(scope, receive, send)
                return

        received_bytes = 0

        async def bounded_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > self.max_bytes:
                    raise _RequestTooLargeError
            return message

        try:
            await self.app(scope, bounded_receive, send)
        except _RequestTooLargeError:
            response = JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content={"detail": "Request payload exceeds size limit."},
            )
            await response(scope, receive, send)


class SecurityHeadersMiddleware:
    """Attach baseline defensive HTTP security headers without breaking Swagger UI."""

    _DOCS_PATHS = frozenset({"/docs", "/redoc", "/docs/oauth2-redirect"})

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(
        self, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw_headers = list(message.get("headers") or ())
                existing = {k.lower() for k, _ in raw_headers}
                defaults: list[tuple[bytes, bytes]] = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (
                        b"permissions-policy",
                        b"geolocation=(), microphone=(), camera=()",
                    ),
                ]
                if path not in self._DOCS_PATHS:
                    defaults.append((b"cache-control", b"no-store"))
                for name, val in defaults:
                    if name not in existing:
                        raw_headers.append((name, val))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def parse_iso_date_param(
    raw: str | None,
    *,
    is_end: bool,
    field_name: str,
) -> datetime | None:
    """Parse an ISO-8601 date or timestamp query parameter as UTC datetime."""
    if raw is None or not raw.strip():
        return None
    text = raw.strip()
    if len(text) == 10 and text[4] == "-" and text[7] == "-":
        try:
            parsed_date = datetime.strptime(text, "%Y-%m-%d").date()
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid {field_name} date format; use ISO-8601.",
            ) from exc
        boundary = time.max if is_end else time.min
        return datetime.combine(parsed_date, boundary, tzinfo=UTC)

    normalized = f"{text[:-1]}+00:00" if text.endswith("Z") else text
    try:
        parsed_dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {field_name} timestamp format; use ISO-8601.",
        ) from exc
    if parsed_dt.tzinfo is None:
        return parsed_dt.replace(tzinfo=UTC)
    return parsed_dt.astimezone(UTC)


async def emit_security_event(
    request: Request,
    *,
    event_type: SecurityEventType,
    status_code: int,
    diagnostic_message: str,
    identity_id: str | None = None,
) -> None:
    """Emit a sanitized API security event to n8n without failing the caller."""
    runtime = getattr(request.app.state, "runtime", None)
    n8n_client = getattr(runtime, "n8n_client", None)
    if n8n_client is None:
        return

    client_host = request.client.host if request.client else None
    client_ip_hash = (
        hashlib.sha256(client_host.encode("utf-8")).hexdigest()[:16]
        if client_host
        else None
    )
    event = SecurityEvent(
        event_type=event_type,
        occurred_at=datetime.now(UTC),
        source="api",
        endpoint=request.url.path[:128] or "/",
        status_code=status_code,
        identity_id=identity_id,
        client_ip_hash=client_ip_hash,
        correlation_id=str(uuid4()),
        diagnostic_message=diagnostic_message[:500],
    )
    try:
        await n8n_client.send_security_event(event)
    except Exception as exc:  # noqa: BLE001 - monitoring must never break responses
        logger.warning(
            "Security event dispatch failed (%s).",
            type(exc).__name__,
        )
