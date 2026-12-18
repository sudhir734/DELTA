import json
import math
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from database.connection import Database, DatabaseError


def _normalize_utc(value: datetime | None = None) -> datetime:
    current = value or datetime.now(UTC)
    if current.tzinfo is None:
        return current.replace(tzinfo=UTC)
    return current.astimezone(UTC)


class DiscoveryRepository:
    """SQLite persistence and TTL cache for M9 subdomain & URL discovery."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def initialize(self) -> None:
        self._database.initialize()

    def get_cached(
        self,
        provider_name: str,
        root_domain: str,
        cache_key: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        provider_norm = provider_name.strip().casefold()
        domain_norm = root_domain.strip().lower().rstrip(".")
        key_norm = cache_key.strip()[:2048]
        current_time = _normalize_utc(now)

        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT response_payload, expires_at
                FROM discovery_cache
                WHERE provider_name = ?
                  AND root_domain = ?
                  AND cache_key = ?
                """,
                (provider_norm, domain_norm, key_norm),
            ).fetchone()
            if row is None:
                return None

            try:
                expires_at = _normalize_utc(
                    datetime.fromisoformat(row["expires_at"])
                )
            except ValueError as exc:
                raise DatabaseError(
                    "A cached discovery timestamp is invalid."
                ) from exc

            if expires_at <= current_time:
                with connection:
                    connection.execute(
                        """
                        DELETE FROM discovery_cache
                        WHERE provider_name = ?
                          AND root_domain = ?
                          AND cache_key = ?
                        """,
                        (provider_norm, domain_norm, key_norm),
                    )
                return None

            try:
                payload = json.loads(row["response_payload"])
                if not isinstance(payload, dict):
                    raise TypeError("Cached discovery payload must be JSON object.")
                return payload
            except (json.JSONDecodeError, TypeError) as exc:
                raise DatabaseError(
                    "A cached discovery entry is invalid."
                ) from exc

    def set_cached(
        self,
        provider_name: str,
        root_domain: str,
        cache_key: str,
        payload: dict[str, Any],
        *,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> bool:
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            return False

        provider_norm = provider_name.strip().casefold()
        domain_norm = root_domain.strip().lower().rstrip(".")
        key_norm = cache_key.strip()[:2048]
        current_time = _normalize_utc(now)
        expires_at = current_time + timedelta(seconds=ttl_seconds)
        payload_json = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":")
        )

        with self._database.connection() as connection, connection:
            connection.execute(
                """
                INSERT INTO discovery_cache (
                    provider_name,
                    root_domain,
                    cache_key,
                    response_payload,
                    cached_at,
                    expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (provider_name, root_domain, cache_key)
                DO UPDATE SET
                    response_payload = excluded.response_payload,
                    cached_at = excluded.cached_at,
                    expires_at = excluded.expires_at
                """,
                (
                    provider_norm,
                    domain_norm,
                    key_norm,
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
                SELECT provider_name, root_domain, cache_key, expires_at
                FROM discovery_cache
                """
            ).fetchall()
            expired: list[tuple[str, str, str]] = []
            for row in rows:
                try:
                    expires_at = _normalize_utc(
                        datetime.fromisoformat(row["expires_at"])
                    )
                except ValueError:
                    expired.append(
                        (
                            row["provider_name"],
                            row["root_domain"],
                            row["cache_key"],
                        )
                    )
                    continue
                if expires_at <= current_time:
                    expired.append(
                        (
                            row["provider_name"],
                            row["root_domain"],
                            row["cache_key"],
                        )
                    )
            if not expired:
                return 0
            with connection:
                connection.executemany(
                    """
                    DELETE FROM discovery_cache
                    WHERE provider_name = ?
                      AND root_domain = ?
                      AND cache_key = ?
                    """,
                    expired,
                )
        return len(expired)

    def save_discovery_scan(
        self,
        *,
        discovery_id: str,
        telegram_user_id: int | None,
        api_identity: str | None,
        submitted_target: str,
        root_domain: str,
        discovery_status: str,
        subdomain_count: int,
        url_count: int,
        endpoint_count: int,
        report_payload: dict[str, Any],
        assets: Sequence[dict[str, Any]],
        created_at: datetime,
    ) -> None:
        if (telegram_user_id is None) == (api_identity is None):
            raise ValueError(
                "Discovery scan requires exactly one owner (Telegram or API)."
            )
        created_utc = _normalize_utc(created_at)
        report_json = json.dumps(
            report_payload, ensure_ascii=False, separators=(",", ":")
        )

        with self._database.connection() as connection, connection:
            connection.execute(
                """
                INSERT INTO discovery_scans (
                    id,
                    telegram_user_id,
                    api_identity,
                    submitted_target,
                    root_domain,
                    discovery_status,
                    subdomain_count,
                    url_count,
                    endpoint_count,
                    report_json,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (id) DO UPDATE SET
                    discovery_status = excluded.discovery_status,
                    subdomain_count = excluded.subdomain_count,
                    url_count = excluded.url_count,
                    endpoint_count = excluded.endpoint_count,
                    report_json = excluded.report_json
                """,
                (
                    discovery_id,
                    telegram_user_id,
                    api_identity,
                    submitted_target[:2048],
                    root_domain[:253],
                    discovery_status,
                    max(0, int(subdomain_count)),
                    max(0, int(url_count)),
                    max(0, int(endpoint_count)),
                    report_json,
                    created_utc.isoformat(),
                ),
            )
            if assets:
                rows_to_insert = [
                    (
                        discovery_id,
                        item["asset_type"],
                        str(item["value"])[:2048],
                        item.get("hostname"),
                        item.get("related_ip"),
                        str(item.get("source") or "discovery"),
                        str(item.get("confidence") or "LOW"),
                        item.get("http_status"),
                        item.get("evidence"),
                        _normalize_utc(item.get("discovered_at")).isoformat()
                        if isinstance(item.get("discovered_at"), datetime)
                        else str(
                            item.get("discovered_at") or created_utc.isoformat()
                        ),
                    )
                    for item in assets
                ]
                connection.executemany(
                    """
                    INSERT INTO discovery_assets (
                        discovery_id,
                        asset_type,
                        value,
                        hostname,
                        related_ip,
                        source,
                        confidence,
                        http_status,
                        evidence,
                        discovered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    rows_to_insert,
                )

    def get_api_discovery_report(
        self, discovery_id: str, api_identity: str
    ) -> dict[str, Any] | None:
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT report_json
                FROM discovery_scans
                WHERE id = ? AND api_identity = ?
                """,
                (discovery_id, api_identity),
            ).fetchone()
        return self._decode_report(row)

    def get_user_discovery_report(
        self, discovery_id: str, telegram_user_id: int
    ) -> dict[str, Any] | None:
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT report_json
                FROM discovery_scans
                WHERE id = ? AND telegram_user_id = ?
                """,
                (discovery_id, telegram_user_id),
            ).fetchone()
        return self._decode_report(row)

    def list_api_discovery_scans(
        self,
        api_identity: str,
        *,
        root_domain: str | None = None,
        status: str | None = None,
        search: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses = ["api_identity = ?"]
        params: list[Any] = [api_identity]
        if root_domain:
            clauses.append("root_domain = ?")
            params.append(root_domain.strip().lower().rstrip("."))
        if status:
            clauses.append("discovery_status = ?")
            params.append(status.strip().lower())
        if search:
            clauses.append("(root_domain LIKE ? OR id LIKE ? OR submitted_target LIKE ?)")
            pattern = f"%{search.strip()}%"
            params.extend([pattern, pattern, pattern])

        where_sql = " AND ".join(clauses)
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)

        with self._database.connection() as connection:
            total = int(
                connection.execute(
                    f"SELECT COUNT(*) AS cnt FROM discovery_scans WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = connection.execute(
                f"""
                SELECT id, submitted_target, root_domain, discovery_status,
                       subdomain_count, url_count, endpoint_count, created_at
                FROM discovery_scans
                WHERE {where_sql}
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, bounded_limit, bounded_offset),
            ).fetchall()

        return [
            {
                "discovery_id": row["id"],
                "submitted_target": row["submitted_target"],
                "root_domain": row["root_domain"],
                "discovery_status": row["discovery_status"],
                "subdomain_count": row["subdomain_count"],
                "url_count": row["url_count"],
                "endpoint_count": row["endpoint_count"],
                "created_at": row["created_at"],
            }
            for row in rows
        ], total

    def list_api_discovery_assets(
        self,
        discovery_id: str,
        api_identity: str,
        *,
        asset_types: Sequence[str] | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int] | None:
        with self._database.connection() as connection:
            owns_row = connection.execute(
                "SELECT 1 FROM discovery_scans WHERE id = ? AND api_identity = ?",
                (discovery_id, api_identity),
            ).fetchone()
            if owns_row is None:
                return None

            clauses = ["discovery_id = ?"]
            params: list[Any] = [discovery_id]
            if asset_types:
                placeholders = ", ".join("?" for _ in asset_types)
                clauses.append(f"asset_type IN ({placeholders})")
                params.extend(asset_types)
            if search:
                clauses.append("(value LIKE ? OR COALESCE(hostname, '') LIKE ? OR source LIKE ?)")
                pattern = f"%{search.strip()}%"
                params.extend([pattern, pattern, pattern])

            where_sql = " AND ".join(clauses)
            bounded_limit = max(1, min(limit, 200))
            bounded_offset = max(0, offset)
            total = int(
                connection.execute(
                    f"SELECT COUNT(*) AS cnt FROM discovery_assets WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = connection.execute(
                f"""
                SELECT asset_type, value, hostname, related_ip, source,
                       confidence, http_status, evidence, discovered_at
                FROM discovery_assets
                WHERE {where_sql}
                ORDER BY id ASC
                LIMIT ? OFFSET ?
                """,
                (*params, bounded_limit, bounded_offset),
            ).fetchall()

        return (
            [
                {
                    "asset_type": row["asset_type"],
                    "value": row["value"],
                    "hostname": row["hostname"],
                    "related_ip": row["related_ip"],
                    "source": row["source"],
                    "confidence": row["confidence"],
                    "http_status": row["http_status"],
                    "evidence": row["evidence"],
                    "discovered_at": row["discovered_at"],
                }
                for row in rows
            ],
            total,
        )

    @staticmethod
    def _decode_report(row: Any) -> dict[str, Any] | None:
        if row is None:
            return None
        try:
            payload = json.loads(row["report_json"])
            if not isinstance(payload, dict):
                raise TypeError("Stored discovery report must be JSON object.")
            return payload
        except (json.JSONDecodeError, TypeError) as exc:
            raise DatabaseError("A stored discovery report is invalid.") from exc
