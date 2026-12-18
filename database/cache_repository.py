import ipaddress
import json
import math
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit, urlunsplit

from pydantic import ValidationError

from core.models import ProviderResult, ProviderStatus, TargetType
from database.connection import Database, DatabaseError

CACHEABLE_STATUSES = frozenset({
    ProviderStatus.SUCCESS,
    ProviderStatus.NOT_FOUND,
})

_CACHE_FIELDS = (
    "provider_name",
    "target_type",
    "provider_status",
    "malicious",
    "suspicious",
    "harmless",
    "undetected",
    "timeout",
    "reputation",
    "confidence",
    "last_analysis_date",
    "error_message",
)


def normalize_cache_target(target_type: TargetType, target: str) -> str:
    """Return a deterministic normalized target string for cache keying."""
    cleaned = target.strip()
    if target_type == "ip":
        try:
            return str(ipaddress.ip_address(cleaned))
        except ValueError:
            return cleaned.lower()

    if target_type == "domain":
        stripped = cleaned.rstrip(".")
        try:
            return stripped.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return stripped.lower()

    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return cleaned

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname
    if not hostname:
        return cleaned
    try:
        normalized_host = str(ipaddress.ip_address(hostname))
        if ":" in normalized_host:
            normalized_host = f"[{normalized_host}]"
    except ValueError:
        try:
            normalized_host = (
                hostname.rstrip(".").encode("idna").decode("ascii").lower()
            )
        except UnicodeError:
            normalized_host = hostname.rstrip(".").lower()

    netloc = normalized_host
    if parsed.port is not None:
        netloc = f"{normalized_host}:{parsed.port}"

    return urlunsplit(
        (scheme, netloc, parsed.path, parsed.query, parsed.fragment)
    )


def _normalize_utc(value: datetime | None) -> datetime:
    current = value or datetime.now(UTC)
    if current.tzinfo is None:
        return current.replace(tzinfo=UTC)
    return current.astimezone(UTC)


class ProviderCacheRepository:
    """Persistent SQLite cache for reusable provider intelligence responses."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def initialize(self) -> None:
        self._database.initialize()

    def get(
        self,
        provider_name: str,
        target_type: TargetType,
        target: str,
        *,
        now: datetime | None = None,
    ) -> ProviderResult | None:
        provider_key = provider_name.strip().casefold()
        normalized = normalize_cache_target(target_type, target)
        current_time = _normalize_utc(now)

        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT response_payload, expires_at
                FROM provider_cache
                WHERE provider_name = ?
                  AND target_type = ?
                  AND normalized_target = ?
                """,
                (provider_key, target_type, normalized),
            ).fetchone()
            if row is None:
                return None

            try:
                expires_at = _normalize_utc(
                    datetime.fromisoformat(row["expires_at"])
                )
            except ValueError as exc:
                raise DatabaseError("A cached provider timestamp is invalid.") from exc

            if expires_at <= current_time:
                with connection:
                    connection.execute(
                        """
                        DELETE FROM provider_cache
                        WHERE provider_name = ?
                          AND target_type = ?
                          AND normalized_target = ?
                        """,
                        (provider_key, target_type, normalized),
                    )
                return None

            try:
                payload = json.loads(row["response_payload"])
                if not isinstance(payload, dict):
                    raise TypeError("Cached payload must be a JSON object.")
                payload["target"] = target
                return ProviderResult(**payload)
            except (json.JSONDecodeError, TypeError, ValueError, ValidationError) as exc:
                raise DatabaseError("A cached provider entry is invalid.") from exc

    def set(
        self,
        provider_name: str,
        target_type: TargetType,
        target: str,
        result: ProviderResult,
        *,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> bool:
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            return False
        if result.provider_status not in CACHEABLE_STATUSES:
            return False

        provider_key = provider_name.strip().casefold()
        normalized = normalize_cache_target(target_type, target)
        current_time = _normalize_utc(now)
        expires_at = current_time + timedelta(seconds=ttl_seconds)

        dumped = result.model_dump(mode="json")
        minimal_payload = {field: dumped[field] for field in _CACHE_FIELDS}
        payload_json = json.dumps(
            minimal_payload,
            ensure_ascii=False,
            separators=(",", ":"),
        )

        with self._database.connection() as connection, connection:
            connection.execute(
                """
                INSERT INTO provider_cache (
                    provider_name,
                    target_type,
                    normalized_target,
                    response_payload,
                    cached_at,
                    expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (provider_name, target_type, normalized_target)
                DO UPDATE SET
                    response_payload = excluded.response_payload,
                    cached_at = excluded.cached_at,
                    expires_at = excluded.expires_at
                """,
                (
                    provider_key,
                    target_type,
                    normalized,
                    payload_json,
                    current_time.isoformat(),
                    expires_at.isoformat(),
                ),
            )
        return True

    def purge_expired(self, *, now: datetime | None = None) -> int:
        current_time = _normalize_utc(now)
        with self._database.connection() as connection:
            rows = connection.execute(
                """
                SELECT provider_name, target_type, normalized_target, expires_at
                FROM provider_cache
                """
            ).fetchall()
            expired_keys = []
            for row in rows:
                try:
                    expires_at = _normalize_utc(
                        datetime.fromisoformat(row["expires_at"])
                    )
                except ValueError:
                    expired_keys.append(
                        (
                            row["provider_name"],
                            row["target_type"],
                            row["normalized_target"],
                        )
                    )
                    continue
                if expires_at <= current_time:
                    expired_keys.append(
                        (
                            row["provider_name"],
                            row["target_type"],
                            row["normalized_target"],
                        )
                    )
            if not expired_keys:
                return 0
            with connection:
                connection.executemany(
                    """
                    DELETE FROM provider_cache
                    WHERE provider_name = ?
                      AND target_type = ?
                      AND normalized_target = ?
                    """,
                    expired_keys,
                )
        return len(expired_keys)

    def count_active_entries(self, *, now: datetime | None = None) -> int:
        current_time = _normalize_utc(now)
        with self._database.connection() as connection:
            rows = connection.execute(
                "SELECT expires_at FROM provider_cache"
            ).fetchall()
        active = 0
        for row in rows:
            try:
                expires_at = _normalize_utc(
                    datetime.fromisoformat(row["expires_at"])
                )
            except ValueError:
                continue
            if expires_at > current_time:
                active += 1
        return active
