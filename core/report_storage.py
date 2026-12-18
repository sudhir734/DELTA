import hashlib
import math
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9_-]+")
_MANAGED_EXTENSIONS = frozenset({".json", ".csv", ".txt"})


def sanitize_filename(filename: str) -> str:
    """Validate a single-segment safe report filename (blocks path traversal)."""
    if not isinstance(filename, str):
        raise TypeError("Report filename must be a string.")
    if "\x00" in filename or "/" in filename or "\\" in filename:
        raise ValueError("Report filename contains disallowed path characters.")
    candidate = Path(filename).name
    if candidate in {"", ".", ".."} or ".." in candidate:
        raise ValueError("Report filename is invalid.")
    if not _SAFE_FILENAME_RE.fullmatch(candidate):
        raise ValueError("Report filename contains unsupported characters.")
    return candidate


def _sanitize_token(value: str, *, fallback: str = "report") -> str:
    cleaned = _SAFE_TOKEN_RE.sub("_", value.strip()).strip("._-")
    return (cleaned[:32] or fallback).lower()


class ReportStorage:
    """Manages safe, deduplicated, retention-bounded export files in reports/."""

    def __init__(
        self,
        reports_dir: str | Path,
        *,
        retention_hours: float = 24.0,
    ) -> None:
        if not math.isfinite(retention_hours) or retention_hours <= 0:
            raise ValueError("retention_hours must be a positive number.")
        self._base_dir = Path(reports_dir).expanduser().resolve()
        self._retention_hours = retention_hours

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    @property
    def retention_hours(self) -> float:
        return self._retention_hours

    def ensure_directory(self) -> Path:
        self._base_dir.mkdir(parents=True, exist_ok=True)
        return self._base_dir

    def resolve_safe_path(self, filename: str) -> Path:
        safe_name = sanitize_filename(filename)
        base = self._base_dir.resolve()
        candidate = (base / safe_name).resolve()
        if candidate.parent != base:
            raise ValueError("Unsafe report path rejected.")
        return candidate

    def store_export(
        self,
        content: str | bytes,
        *,
        prefix: str,
        owner_tag: str,
        extension: Literal["json", "csv", "txt"],
        now: datetime | None = None,
    ) -> Path:
        """Persist a deduplicated export artifact after enforcing retention cleanup."""
        self.ensure_directory()
        self.purge_expired(now=now)

        raw_bytes = (
            content.encode("utf-8") if isinstance(content, str) else content
        )
        digest = hashlib.sha256(raw_bytes).hexdigest()[:16]
        safe_prefix = _sanitize_token(prefix, fallback="export")
        safe_owner = _sanitize_token(owner_tag, fallback="owner")
        filename = sanitize_filename(
            f"delta_{safe_prefix}_{safe_owner}_{digest}.{extension}"
        )
        target_path = self.resolve_safe_path(filename)

        current_time = now or datetime.now(UTC)
        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=UTC)
        epoch = current_time.timestamp()

        if target_path.exists():
            # Reuse identical file rather than creating duplicate exports.
            os.utime(target_path, (epoch, epoch))
            return target_path

        target_path.write_bytes(raw_bytes)
        os.utime(target_path, (epoch, epoch))
        return target_path

    def purge_expired(self, *, now: datetime | None = None) -> int:
        """Delete managed export files older than the configured retention period."""
        if not self._base_dir.exists():
            return 0
        current_time = now or datetime.now(UTC)
        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=UTC)
        cutoff_epoch = (
            current_time - timedelta(hours=self._retention_hours)
        ).timestamp()

        removed = 0
        for entry in self._base_dir.iterdir():
            if not entry.is_file():
                continue
            if entry.suffix.lower() not in _MANAGED_EXTENSIONS:
                continue
            try:
                resolved = entry.resolve()
                if resolved.parent != self._base_dir:
                    continue
                if resolved.stat().st_mtime <= cutoff_epoch:
                    resolved.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                continue
        return removed
