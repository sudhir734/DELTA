import json
import math
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from database.connection import Database, DatabaseError


def _normalize_utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class RepoScannerRepository:
    """SQLite persistence and hash caching repository for M11 GitHub repo scans."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def get_cached_hash(
        self,
        provider_name: str,
        sha256_hex: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        provider_norm = provider_name.strip().casefold()
        hash_norm = sha256_hex.strip().lower()
        if not provider_norm or len(hash_norm) != 64:
            return None
        current_time = _normalize_utc(now)

        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT response_payload, expires_at
                FROM repo_hash_cache
                WHERE provider_name = ? AND sha256 = ?
                """,
                (provider_norm, hash_norm),
            ).fetchone()
        if row is None:
            return None
        try:
            expires_at = _normalize_utc(datetime.fromisoformat(row["expires_at"]))
        except ValueError:
            self._delete_cached_hash(provider_norm, hash_norm)
            return None
        if expires_at <= current_time:
            self._delete_cached_hash(provider_norm, hash_norm)
            return None
        try:
            decoded = json.loads(row["response_payload"])
            return decoded if isinstance(decoded, dict) else None
        except json.JSONDecodeError:
            self._delete_cached_hash(provider_norm, hash_norm)
            return None

    def set_cached_hash(
        self,
        provider_name: str,
        sha256_hex: str,
        payload: dict[str, Any],
        *,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> bool:
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            return False
        provider_norm = provider_name.strip().casefold()
        hash_norm = sha256_hex.strip().lower()
        if not provider_norm or len(hash_norm) != 64:
            return False
        current_time = _normalize_utc(now)
        expires_at = current_time + timedelta(seconds=ttl_seconds)
        payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self._database.connection() as connection, connection:
            connection.execute(
                """
                INSERT INTO repo_hash_cache (
                    provider_name, sha256, response_payload, cached_at, expires_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (provider_name, sha256) DO UPDATE SET
                    response_payload = excluded.response_payload,
                    cached_at = excluded.cached_at,
                    expires_at = excluded.expires_at
                """,
                (
                    provider_norm,
                    hash_norm,
                    payload_json,
                    current_time.isoformat(),
                    expires_at.isoformat(),
                ),
            )
        return True

    def purge_expired_hash_cache(self, *, now: datetime | None = None) -> int:
        current_time = _normalize_utc(now)
        with self._database.connection() as connection:
            rows = connection.execute(
                "SELECT provider_name, sha256, expires_at FROM repo_hash_cache"
            ).fetchall()
            expired: list[tuple[str, str]] = []
            for row in rows:
                try:
                    exp = _normalize_utc(datetime.fromisoformat(row["expires_at"]))
                except ValueError:
                    expired.append((row["provider_name"], row["sha256"]))
                    continue
                if exp <= current_time:
                    expired.append((row["provider_name"], row["sha256"]))
            if not expired:
                return 0
            with connection:
                connection.executemany(
                    "DELETE FROM repo_hash_cache WHERE provider_name = ? AND sha256 = ?",
                    expired,
                )
        return len(expired)

    def _delete_cached_hash(self, provider_norm: str, hash_norm: str) -> None:
        with self._database.connection() as connection, connection:
            connection.execute(
                "DELETE FROM repo_hash_cache WHERE provider_name = ? AND sha256 = ?",
                (provider_norm, hash_norm),
            )

    def save_repo_scan(
        self,
        *,
        scan_id: str,
        telegram_user_id: int | None,
        api_identity: str | None,
        submitted_target: str,
        owner: str,
        repo_name: str,
        full_name: str,
        scan_status: str,
        risk_score: int | None,
        risk_category: str,
        confidence: str,
        finding_count: int,
        secret_count: int,
        dependency_count: int,
        files_analyzed: int,
        report_payload: dict[str, Any],
        metadata_payload: dict[str, Any] | None,
        file_rows: Sequence[dict[str, Any]],
        finding_rows: Sequence[dict[str, Any]],
        dependency_rows: Sequence[dict[str, Any]],
        created_at: datetime,
    ) -> None:
        if (telegram_user_id is None) == (api_identity is None):
            raise ValueError("Repository scan requires exactly one owner.")
        created_utc = _normalize_utc(created_at)
        report_json = json.dumps(
            report_payload, ensure_ascii=False, separators=(",", ":")
        )

        with self._database.connection() as connection, connection:
            connection.execute(
                """
                INSERT INTO repo_scans (
                    id, telegram_user_id, api_identity, submitted_target,
                    owner, repo_name, full_name, scan_status, risk_score,
                    risk_category, confidence, finding_count, secret_count,
                    dependency_count, files_analyzed, report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (id) DO UPDATE SET
                    scan_status = excluded.scan_status,
                    risk_score = excluded.risk_score,
                    risk_category = excluded.risk_category,
                    confidence = excluded.confidence,
                    finding_count = excluded.finding_count,
                    secret_count = excluded.secret_count,
                    dependency_count = excluded.dependency_count,
                    files_analyzed = excluded.files_analyzed,
                    report_json = excluded.report_json
                """,
                (
                    scan_id,
                    telegram_user_id,
                    api_identity,
                    submitted_target[:2048],
                    owner[:100],
                    repo_name[:128],
                    full_name[:256],
                    scan_status,
                    risk_score,
                    risk_category,
                    confidence,
                    max(0, int(finding_count)),
                    max(0, int(secret_count)),
                    max(0, int(dependency_count)),
                    max(0, int(files_analyzed)),
                    report_json,
                    created_utc.isoformat(),
                ),
            )

            if metadata_payload is not None:
                connection.execute(
                    """
                    INSERT INTO repo_metadata (
                        scan_id, default_branch, visibility, primary_language,
                        stars_count, forks_count, size_kb, file_count,
                        license_name, source, retrieved_at, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (scan_id) DO UPDATE SET
                        default_branch = excluded.default_branch,
                        visibility = excluded.visibility,
                        primary_language = excluded.primary_language,
                        stars_count = excluded.stars_count,
                        forks_count = excluded.forks_count,
                        size_kb = excluded.size_kb,
                        file_count = excluded.file_count,
                        license_name = excluded.license_name,
                        metadata_json = excluded.metadata_json
                    """,
                    (
                        scan_id,
                        metadata_payload.get("default_branch"),
                        metadata_payload.get("visibility"),
                        metadata_payload.get("primary_language"),
                        metadata_payload.get("stars_count"),
                        metadata_payload.get("forks_count"),
                        metadata_payload.get("size_kb"),
                        max(0, int(metadata_payload.get("file_count", 0))),
                        metadata_payload.get("license_name"),
                        str(metadata_payload.get("source") or "GitHub-API"),
                        str(
                            metadata_payload.get("retrieved_at")
                            or created_utc.isoformat()
                        ),
                        json.dumps(
                            metadata_payload, ensure_ascii=False, separators=(",", ":")
                        ),
                    ),
                )

            if file_rows:
                connection.executemany(
                    """
                    INSERT INTO repo_file_analyses (
                        scan_id, file_path, language, file_size, sha256,
                        analyzed, skip_reason, reputation_status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(f["file_path"])[:1024],
                            f.get("language"),
                            f.get("file_size"),
                            f.get("sha256"),
                            1 if f.get("analyzed") else 0,
                            f.get("skip_reason"),
                            f.get("reputation_status"),
                            created_utc.isoformat(),
                        )
                        for f in file_rows
                    ],
                )

            if finding_rows:
                connection.executemany(
                    """
                    INSERT INTO repo_findings (
                        scan_id, finding_category, rule_id, title, severity,
                        confidence, file_path, line_number, masked_evidence,
                        finding_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(item["finding_category"]),
                            str(item["rule_id"])[:128],
                            str(item["title"])[:256],
                            str(item["severity"]),
                            str(item["confidence"]),
                            str(item["file_path"])[:1024],
                            item.get("line_number"),
                            str(item["masked_evidence"])[:512],
                            json.dumps(
                                item["payload"], ensure_ascii=False, separators=(",", ":")
                            ),
                            created_utc.isoformat(),
                        )
                        for item in finding_rows
                    ],
                )

            if dependency_rows:
                connection.executemany(
                    """
                    INSERT INTO repo_dependencies (
                        scan_id, manifest_path, ecosystem, package_name,
                        declared_version, normalized_version, dep_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(dep["manifest_path"])[:1024],
                            str(dep["ecosystem"])[:64],
                            str(dep["package_name"])[:256],
                            str(dep.get("declared_version") or "")[:64],
                            dep.get("normalized_version"),
                            json.dumps(
                                dep["payload"], ensure_ascii=False, separators=(",", ":")
                            ),
                            created_utc.isoformat(),
                        )
                        for dep in dependency_rows
                    ],
                )

    def get_api_repo_report(
        self, scan_id: str, api_identity: str
    ) -> dict[str, Any] | None:
        with self._database.connection() as connection:
            row = connection.execute(
                "SELECT report_json FROM repo_scans WHERE id = ? AND api_identity = ?",
                (scan_id, api_identity),
            ).fetchone()
        return self._decode_json(row, "report_json")

    def get_user_repo_report(
        self, scan_id: str, telegram_user_id: int
    ) -> dict[str, Any] | None:
        with self._database.connection() as connection:
            row = connection.execute(
                "SELECT report_json FROM repo_scans WHERE id = ? AND telegram_user_id = ?",
                (scan_id, telegram_user_id),
            ).fetchone()
        return self._decode_json(row, "report_json")

    def get_api_repo_metadata(
        self, scan_id: str, api_identity: str
    ) -> dict[str, Any] | None:
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT m.metadata_json
                FROM repo_metadata m
                INNER JOIN repo_scans s ON s.id = m.scan_id
                WHERE m.scan_id = ? AND s.api_identity = ?
                """,
                (scan_id, api_identity),
            ).fetchone()
        return self._decode_json(row, "metadata_json")

    def list_api_repo_scans(
        self,
        api_identity: str,
        *,
        search: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses = ["api_identity = ?"]
        params: list[Any] = [api_identity]
        if search:
            clauses.append("(full_name LIKE ? OR id LIKE ? OR submitted_target LIKE ?)")
            pat = f"%{search.strip()}%"
            params.extend([pat, pat, pat])
        where_sql = " AND ".join(clauses)
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)

        with self._database.connection() as connection:
            total = int(
                connection.execute(
                    f"SELECT COUNT(*) AS cnt FROM repo_scans WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = connection.execute(
                f"""
                SELECT id, submitted_target, full_name, scan_status, risk_score,
                       risk_category, confidence, finding_count, secret_count,
                       dependency_count, files_analyzed, created_at
                FROM repo_scans
                WHERE {where_sql}
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, bounded_limit, bounded_offset),
            ).fetchall()

        return [
            {
                "scan_id": r["id"],
                "submitted_target": r["submitted_target"],
                "full_name": r["full_name"],
                "scan_status": r["scan_status"],
                "risk_score": r["risk_score"],
                "risk_category": r["risk_category"],
                "confidence": r["confidence"],
                "finding_count": r["finding_count"],
                "secret_count": r["secret_count"],
                "dependency_count": r["dependency_count"],
                "files_analyzed": r["files_analyzed"],
                "created_at": r["created_at"],
            }
            for r in rows
        ], total

    def list_api_repo_findings(
        self,
        scan_id: str,
        api_identity: str,
        *,
        category: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int] | None:
        with self._database.connection() as connection:
            owns = connection.execute(
                "SELECT 1 FROM repo_scans WHERE id = ? AND api_identity = ?",
                (scan_id, api_identity),
            ).fetchone()
            if owns is None:
                return None

            clauses = ["scan_id = ?"]
            params: list[Any] = [scan_id]
            if category:
                clauses.append("finding_category = ?")
                params.append(category)
            if severity:
                clauses.append("severity = ?")
                params.append(severity.upper())
            if search:
                clauses.append("(title LIKE ? OR file_path LIKE ? OR rule_id LIKE ?)")
                pat = f"%{search.strip()}%"
                params.extend([pat, pat, pat])
            where_sql = " AND ".join(clauses)
            bounded_limit = max(1, min(limit, 200))
            bounded_offset = max(0, offset)

            total = int(
                connection.execute(
                    f"SELECT COUNT(*) AS cnt FROM repo_findings WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = connection.execute(
                f"""
                SELECT finding_json
                FROM repo_findings
                WHERE {where_sql}
                ORDER BY
                    CASE severity
                        WHEN 'CRITICAL' THEN 5
                        WHEN 'HIGH' THEN 4
                        WHEN 'MEDIUM' THEN 3
                        WHEN 'LOW' THEN 2
                        ELSE 1
                    END DESC,
                    id ASC
                LIMIT ? OFFSET ?
                """,
                (*params, bounded_limit, bounded_offset),
            ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            decoded = self._decode_json(r, "finding_json")
            if decoded is not None:
                out.append(decoded)
        return out, total

    def list_api_repo_dependencies(
        self,
        scan_id: str,
        api_identity: str,
        *,
        ecosystem: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int] | None:
        with self._database.connection() as connection:
            owns = connection.execute(
                "SELECT 1 FROM repo_scans WHERE id = ? AND api_identity = ?",
                (scan_id, api_identity),
            ).fetchone()
            if owns is None:
                return None

            clauses = ["scan_id = ?"]
            params: list[Any] = [scan_id]
            if ecosystem:
                clauses.append("ecosystem = ?")
                params.append(ecosystem.lower())
            where_sql = " AND ".join(clauses)
            bounded_limit = max(1, min(limit, 200))
            bounded_offset = max(0, offset)

            total = int(
                connection.execute(
                    f"SELECT COUNT(*) AS cnt FROM repo_dependencies WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = connection.execute(
                f"""
                SELECT dep_json
                FROM repo_dependencies
                WHERE {where_sql}
                ORDER BY ecosystem ASC, package_name ASC, declared_version ASC, id ASC
                LIMIT ? OFFSET ?
                """,
                (*params, bounded_limit, bounded_offset),
            ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            decoded = self._decode_json(r, "dep_json")
            if decoded is not None:
                out.append(decoded)
        return out, total

    @staticmethod
    def _decode_json(row: Any, column: str) -> dict[str, Any] | None:
        if row is None:
            return None
        try:
            payload = json.loads(row[column])
            if not isinstance(payload, dict):
                raise TypeError(f"{column} is not a JSON object.")
            return payload
        except (json.JSONDecodeError, TypeError) as exc:
            raise DatabaseError(f"Stored {column} record is invalid.") from exc
