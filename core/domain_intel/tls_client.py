import asyncio
import hashlib
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from core.domain_intel.models import IntelLookupStatus, TlsIntelligence
from core.domain_intel.network import is_restricted_hostname, is_restricted_ip

_NEARING_EXPIRY_DAYS = 30


@dataclass(frozen=True)
class TlsProbeRaw:
    verified: bool
    connected_ip: str
    tls_version: str | None = None
    peercert: dict[str, Any] | None = None
    der_bytes: bytes | None = None
    chain_subjects: tuple[str, ...] = ()
    error_reason: str | None = None
    expired_flag: bool | None = None
    mismatch_flag: bool | None = None
    chain_valid_flag: bool | None = None
    timed_out: bool = False


async def _default_verified_tls_probe(
    hostname: str,
    connect_ip: str,
    port: int,
    timeout: float,
) -> TlsProbeRaw:
    """Connect to a validated public IP with strict TLS verification enabled."""
    if is_restricted_ip(connect_ip) or is_restricted_hostname(hostname):
        raise ValueError("Refusing TLS connection to restricted address.")

    context = ssl.create_default_context()
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True

    writer = None
    try:
        conn = asyncio.open_connection(
            host=connect_ip,
            port=port,
            ssl=context,
            server_hostname=hostname,
        )
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        _ = reader
        ssl_obj = writer.get_extra_info("ssl_object")
        peercert = ssl_obj.getpeercert() if ssl_obj else None
        der_bytes = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
        tls_version = ssl_obj.version() if ssl_obj else None
        return TlsProbeRaw(
            verified=True,
            connected_ip=connect_ip,
            tls_version=tls_version,
            peercert=peercert if isinstance(peercert, dict) else None,
            der_bytes=der_bytes,
        )
    except TimeoutError:
        return TlsProbeRaw(
            verified=False,
            connected_ip=connect_ip,
            timed_out=True,
            error_reason="TLS handshake timed out.",
        )
    except ssl.SSLCertVerificationError as exc:
        msg = str(exc.verify_message or exc).lower()
        return TlsProbeRaw(
            verified=False,
            connected_ip=connect_ip,
            expired_flag=("expired" in msg),
            mismatch_flag=("mismatch" in msg or "doesn't match" in msg),
            chain_valid_flag=False,
            error_reason=f"TLS verification failed: {exc.verify_message or type(exc).__name__}",
        )
    except (OSError, ssl.SSLError) as exc:
        return TlsProbeRaw(
            verified=False,
            connected_ip=connect_ip,
            error_reason=f"TLS connection failed ({type(exc).__name__}).",
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


def _format_rdn(rdn_seq: Any) -> str | None:
    if not isinstance(rdn_seq, (tuple, list)):
        return None
    parts = []
    for rdn in rdn_seq:
        if not isinstance(rdn, (tuple, list)):
            continue
        for pair in rdn:
            if isinstance(pair, (tuple, list)) and len(pair) == 2:
                parts.append(f"{pair[0]}={pair[1]}")
    return ", ".join(parts) if parts else None


def _parse_asn1_time(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        epoch = ssl.cert_time_to_seconds(raw.strip())
    except ValueError:
        return None
    return datetime.fromtimestamp(epoch, UTC)


class TlsCertificateClient:
    """Authorized, verification-enforcing SSL/TLS certificate inspector."""

    def __init__(
        self,
        *,
        timeout: float = 5.0,
        max_concurrency: int = 3,
        probe_fn: Callable[
            [str, str, int, float], Awaitable[TlsProbeRaw]
        ] = _default_verified_tls_probe,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._timeout = timeout
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._probe_fn = probe_fn
        self._wall_clock = wall_clock

    async def inspect(
        self,
        hostname: str,
        resolved_ips: list[str],
        *,
        authorized: bool,
        port: int = 443,
    ) -> TlsIntelligence:
        now = self._wall_clock()
        if not authorized:
            return TlsIntelligence(
                status=IntelLookupStatus.NOT_AUTHORIZED,
                authorized=False,
                host=hostname,
                port=port,
                retrieved_at=now,
                error_message=(
                    "Active TLS probing skipped because explicit authorization "
                    "was not granted."
                ),
            )

        if is_restricted_hostname(hostname):
            return TlsIntelligence(
                status=IntelLookupStatus.BLOCKED_SSRF,
                authorized=True,
                host=hostname,
                port=port,
                retrieved_at=now,
                error_message="TLS probe blocked for restricted hostname.",
            )

        public_ips = [ip for ip in resolved_ips if not is_restricted_ip(ip)]
        if resolved_ips and not public_ips:
            return TlsIntelligence(
                status=IntelLookupStatus.BLOCKED_SSRF,
                authorized=True,
                host=hostname,
                port=port,
                retrieved_at=now,
                error_message="TLS probe blocked because all resolved IPs are restricted.",
            )
        if not public_ips:
            return TlsIntelligence(
                status=IntelLookupStatus.UNAVAILABLE,
                authorized=True,
                host=hostname,
                port=port,
                retrieved_at=now,
                error_message="No validated public IP address available for TLS check.",
            )

        async with self._semaphore:
            raw = await self._probe_fn(hostname, public_ips[0], port, self._timeout)

        if raw.timed_out:
            return TlsIntelligence(
                status=IntelLookupStatus.TIMEOUT,
                authorized=True,
                verified=False,
                host=hostname,
                connected_ip=raw.connected_ip,
                port=port,
                retrieved_at=now,
                error_message=raw.error_reason or "TLS handshake timed out.",
            )

        cert = raw.peercert or {}
        subject = _format_rdn(cert.get("subject"))
        issuer = _format_rdn(cert.get("issuer"))
        san_raw = cert.get("subjectAltName")
        san_names = (
            [
                str(value)
                for kind, value in san_raw
                if kind in {"DNS", "IP Address"} and isinstance(value, str)
            ]
            if isinstance(san_raw, (tuple, list))
            else []
        )
        valid_from = _parse_asn1_time(cert.get("notBefore"))
        valid_until = _parse_asn1_time(cert.get("notAfter"))

        expired = raw.expired_flag
        nearing_expiration: bool | None = None
        if valid_until is not None:
            expired = valid_until <= now if expired is None else (expired or valid_until <= now)
            nearing_expiration = (
                not expired and valid_until <= now + timedelta(days=_NEARING_EXPIRY_DAYS)
            )

        hostname_mismatch = raw.mismatch_flag
        if hostname_mismatch is None and san_names:
            hostname_mismatch = not _matches_any_san(hostname, san_names)

        fingerprint = (
            hashlib.sha256(raw.der_bytes).hexdigest()
            if raw.der_bytes
            else None
        )
        chain_valid = raw.chain_valid_flag if raw.chain_valid_flag is not None else raw.verified

        return TlsIntelligence(
            status=(
                IntelLookupStatus.SUCCESS
                if raw.verified and not expired and not hostname_mismatch
                else IntelLookupStatus.PARTIAL
                if cert
                else IntelLookupStatus.UNAVAILABLE
            ),
            authorized=True,
            verified=raw.verified,
            host=hostname,
            connected_ip=raw.connected_ip,
            port=port,
            subject=subject,
            issuer=issuer,
            san_names=san_names,
            valid_from=valid_from,
            valid_until=valid_until,
            expired=expired,
            nearing_expiration=nearing_expiration,
            hostname_mismatch=hostname_mismatch,
            chain_valid=chain_valid,
            fingerprint_sha256=fingerprint,
            tls_version=raw.tls_version,
            chain_subjects=list(raw.chain_subjects),
            ct_scts_present=None,
            retrieved_at=now,
            error_message=raw.error_reason,
        )


def _matches_any_san(hostname: str, san_names: list[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for pattern in san_names:
        cand = pattern.lower().rstrip(".")
        if cand == host:
            return True
        if cand.startswith("*.") and "." in host:
            suffix = cand[1:]  # ".example.com"
            head = host[: -len(suffix)] if host.endswith(suffix) else ""
            if head and "." not in head:
                return True
    return False
