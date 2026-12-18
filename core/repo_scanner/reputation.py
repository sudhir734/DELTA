from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from bot.virustotal import VirusTotalClient
from core.models import ProviderStatus
from core.quota import ProviderQuotaManager
from core.repo_scanner.models import (
    RepoFileHashResult,
    RepoProviderStatus,
)
from database.repo_scanner_repository import RepoScannerRepository

logger = logging.getLogger(__name__)


def compute_sha256_hex(content: bytes) -> str:
    """Compute SHA-256 hex digest locally without transmitting file contents."""
    return hashlib.sha256(content).hexdigest().lower()


class FileHashReputationChecker:
    """Looks up SHA-256 digests against VirusTotal using existing quotas and M11 hash cache."""

    def __init__(
        self,
        *,
        vt_client: VirusTotalClient,
        quota_manager: ProviderQuotaManager | None = None,
        repo_storage: RepoScannerRepository | None = None,
        cache_ttl_seconds: float = 86400.0,
        max_vt_lookups: int = 8,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._vt = vt_client
        self._quota = quota_manager
        self._repo = repo_storage
        self._cache_ttl = cache_ttl_seconds
        self._max_lookups = max(0, max_vt_lookups)
        self._wall_clock = wall_clock

    async def check_hashes(
        self,
        files_with_hashes: list[tuple[str, str]],
    ) -> tuple[list[RepoFileHashResult], RepoProviderStatus]:
        """Lookup SHA-256 hashes (distinct from clean vs unknown); never uploads files."""
        now = self._wall_clock()
        results: list[RepoFileHashResult] = []
        unique_lookups_done = 0
        had_provider_error = False
        had_rate_limit = False

        if not self._vt.is_configured:
            for file_path, digest in files_with_hashes:
                results.append(
                    RepoFileHashResult(
                        file_path=file_path,
                        sha256=digest,
                        reputation_status="unavailable",
                        checked_at=now,
                        detail="VirusTotal API key not configured; local SHA-256 recorded only.",
                    )
                )
            return results, RepoProviderStatus(
                provider_name="VirusTotal-Hash",
                status="NOT_CONFIGURED",
                retrieved_at=now,
                error_message="VirusTotal API key not configured.",
            )

        for file_path, digest in files_with_hashes:
            cached = self._read_cache(digest, now)
            if cached is not None:
                results.append(
                    RepoFileHashResult(
                        file_path=file_path,
                        sha256=digest,
                        reputation_status=cached["reputation_status"],
                        malicious_count=cached.get("malicious_count"),
                        suspicious_count=cached.get("suspicious_count"),
                        cached=True,
                        checked_at=now,
                        detail=cached.get("detail"),
                    )
                )
                continue

            if unique_lookups_done >= self._max_lookups:
                results.append(
                    RepoFileHashResult(
                        file_path=file_path,
                        sha256=digest,
                        reputation_status="skipped",
                        checked_at=now,
                        detail="Per-scan VirusTotal hash lookup budget reached.",
                    )
                )
                continue

            if self._quota is not None:
                acquisition = await self._quota.acquire(
                    VirusTotalClient.provider_name,
                    correlation_id=f"repo-hash:{digest[:12]}",
                )
                if not acquisition.allowed:
                    had_rate_limit = True
                    results.append(
                        RepoFileHashResult(
                            file_path=file_path,
                            sha256=digest,
                            reputation_status="unavailable",
                            checked_at=now,
                            detail=acquisition.reason or "Global VirusTotal quota exhausted.",
                        )
                    )
                    continue

            unique_lookups_done += 1
            vt_res = await self._vt.fetch_file_hash(digest)
            if self._quota is not None:
                await self._quota.record_upstream_response(
                    VirusTotalClient.provider_name,
                    status_code=vt_res.status_code,
                    headers=vt_res.headers,
                    correlation_id=f"repo-hash:{digest[:12]}",
                )

            if vt_res.provider_status == ProviderStatus.NOT_FOUND:
                entry_payload = {
                    "reputation_status": "unknown",
                    "malicious_count": None,
                    "suspicious_count": None,
                    "detail": "SHA-256 not seen in VirusTotal (unknown does not mean clean).",
                }
                self._write_cache(digest, entry_payload, now)
                results.append(
                    RepoFileHashResult(
                        file_path=file_path,
                        sha256=digest,
                        reputation_status="unknown",
                        checked_at=now,
                        detail=entry_payload["detail"],
                    )
                )
                continue

            if vt_res.provider_status == ProviderStatus.SUCCESS:
                mal = vt_res.malicious or 0
                susp = vt_res.suspicious or 0
                if mal > 0:
                    rep_status = "malicious"
                    detail = f"VirusTotal reported {mal} malicious detection(s)."
                elif susp > 0:
                    rep_status = "suspicious"
                    detail = f"VirusTotal reported {susp} suspicious detection(s)."
                else:
                    rep_status = "clean"
                    detail = "Known to VirusTotal with 0 malicious/suspicious detections."
                entry_payload = {
                    "reputation_status": rep_status,
                    "malicious_count": vt_res.malicious,
                    "suspicious_count": vt_res.suspicious,
                    "detail": detail,
                }
                self._write_cache(digest, entry_payload, now)
                results.append(
                    RepoFileHashResult(
                        file_path=file_path,
                        sha256=digest,
                        reputation_status=rep_status,  # type: ignore[arg-type]
                        malicious_count=vt_res.malicious,
                        suspicious_count=vt_res.suspicious,
                        checked_at=now,
                        detail=detail,
                    )
                )
                continue

            if vt_res.provider_status == ProviderStatus.RATE_LIMITED:
                had_rate_limit = True
            else:
                had_provider_error = True
            results.append(
                RepoFileHashResult(
                    file_path=file_path,
                    sha256=digest,
                    reputation_status="unavailable",
                    checked_at=now,
                    detail=vt_res.error_message or "VirusTotal hash lookup failed.",
                )
            )

        status_str = (
            "RATE_LIMITED"
            if had_rate_limit
            else "PARTIAL"
            if had_provider_error
            else "SUCCESS"
        )
        return results, RepoProviderStatus(
            provider_name="VirusTotal-Hash",
            status=status_str,
            retrieved_at=now,
        )

    def _read_cache(self, digest: str, now: datetime) -> dict[str, Any] | None:
        if self._repo is None or self._cache_ttl <= 0:
            return None
        try:
            return self._repo.get_cached_hash("virustotal", digest, now=now)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Repo hash cache read skipped (%s).", type(exc).__name__)
            return None

    def _write_cache(
        self, digest: str, payload: dict[str, Any], now: datetime
    ) -> None:
        if self._repo is None or self._cache_ttl <= 0:
            return
        try:
            self._repo.set_cached_hash(
                "virustotal",
                digest,
                payload,
                ttl_seconds=self._cache_ttl,
                now=now,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Repo hash cache write skipped (%s).", type(exc).__name__)
