import json
import math
from datetime import UTC, datetime, timedelta
from typing import Any

from core.models import TargetType
from database.cache_repository import normalize_cache_target
from database.connection import Database, DatabaseError


def _normalize_utc(value: datetime | None = None) -> datetime:
    current = value or datetime.now(UTC)
    if current.tzinfo is None:
        return current.replace(tzinfo=UTC)
    return current.astimezone(UTC)


class IntelRepository:
    """SQLite persistence for M8 provider cache and correlated intelligence reports."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def initialize(self) -> None:
        self._database.initialize()

    def get_cached(
        self,
        provider_name: str,
        target_type: TargetType,
        target: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        provider_key = provider_name.strip().casefold()
        normalized = normalize_cache_target(target_type, target)
        current_time = _normalize_utc(now)

        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT response_payload, expires_at
                FROM intel_cache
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
                raise DatabaseError("A cached intel timestamp is invalid.") from exc

            if expires_at <= current_time:
                with connection:
                    connection.execute(
                        """
                        DELETE FROM intel_cache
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
                    raise TypeError("Cached intel payload must be a JSON object.")
                return payload
            except (json.JSONDecodeError, TypeError) as exc:
                raise DatabaseError("A cached intel entry is invalid.") from exc

    def set_cached(
        self,
        provider_name: str,
        target_type: TargetType,
        target: str,
        payload: dict[str, Any],
        *,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> bool:
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            return False

        provider_key = provider_name.strip().casefold()
        normalized = normalize_cache_target(target_type, target)
        current_time = _normalize_utc(now)
        expires_at = current_time + timedelta(seconds=ttl_seconds)
        payload_json = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
        )

        with self._database.connection() as connection, connection:
            connection.execute(
                """
                INSERT INTO intel_cache (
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

    def purge_expired_cache(self, *, now: datetime | None = None) -> int:
        current_time = _normalize_utc(now)
        with self._database.connection() as connection:
            rows = connection.execute(
                """
                SELECT provider_name, target_type, normalized_target, expires_at
                FROM intel_cache
                """
            ).fetchall()
            expired = []
            for row in rows:
                try:
                    expires_at = _normalize_utc(
                        datetime.fromisoformat(row["expires_at"])
                    )
                except ValueError:
                    expired.append(
                        (
                            row["provider_name"],
                            row["target_type"],
                            row["normalized_target"],
                        )
                    )
                    continue
                if expires_at <= current_time:
                    expired.append(
                        (
                            row["provider_name"],
                            row["target_type"],
                            row["normalized_target"],
                        )
                    )
            if not expired:
                return 0
            with connection:
                connection.executemany(
                    """
                    DELETE FROM intel_cache
                    WHERE provider_name = ?
                      AND target_type = ?
                      AND normalized_target = ?
                    """,
                    expired,
                )
        return len(expired)

    def save_intel_report(
        self,
        *,
        scan_id: str,
        normalized_target: str,
        payload: dict[str, Any],
        created_at: datetime,
    ) -> None:
        created_utc = _normalize_utc(created_at)
        payload_json = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        with self._database.connection() as connection, connection:
            connection.execute(
                """
                INSERT INTO domain_intel_reports (
                    scan_id, normalized_target, intel_payload, created_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT (scan_id) DO UPDATE SET
                    normalized_target = excluded.normalized_target,
                    intel_payload = excluded.intel_payload,
                    created_at = excluded.created_at
                """,
                (scan_id, normalized_target, payload_json, created_utc.isoformat()),
            )

    def get_api_intel_report(
        self, scan_id: str, api_identity: str
    ) -> dict[str, Any] | None:
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT d.intel_payload
                FROM domain_intel_reports d
                INNER JOIN scans s ON s.id = d.scan_id
                WHERE d.scan_id = ? AND s.api_identity = ?
                """,
                (scan_id, api_identity),
            ).fetchone()
        return self._decode_payload(row)

    def get_user_intel_report(
        self, scan_id: str, telegram_user_id: int
    ) -> dict[str, Any] | None:
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT d.intel_payload
                FROM domain_intel_reports d
                INNER JOIN scans s ON s.id = d.scan_id
                WHERE d.scan_id = ? AND s.telegram_user_id = ?
                """,
                (scan_id, telegram_user_id),
            ).fetchone()
        return self._decode_payload(row)

    def get_recent_api_intel_for_target(
        self,
        normalized_target: str,
        api_identity: str,
        *,
        exclude_scan_id: str | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        params: list[Any] = [normalized_target, api_identity]
        exclude_clause = ""
        if exclude_scan_id is not None:
            exclude_clause = "AND d.scan_id != ?"
            params.append(exclude_scan_id)
        params.append(max(1, min(limit, 20)))
        with self._database.connection() as connection:
            rows = connection.execute(
                f"""
                SELECT d.intel_payload
                FROM domain_intel_reports d
                INNER JOIN scans s ON s.id = d.scan_id
                WHERE d.normalized_target = ?
                  AND s.api_identity = ?
                  {exclude_clause}
                ORDER BY d.created_at DESC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()
        results = []
        for row in rows:
            decoded = self._decode_payload(row)
            if decoded is not None:
                results.append(decoded)
        return results

    @staticmethod
    def _decode_payload(row: Any) -> dict[str, Any] | None:
        if row is None:
            return None
        try:
            payload = json.loads(row["intel_payload"])
            if not isinstance(payload, dict):
                raise TypeError("Stored intel payload must be a JSON object.")
            return payload
        except (json.JSONDecodeError, TypeError) as exc:
            raise DatabaseError("A stored domain intelligence record is invalid.") from exc
