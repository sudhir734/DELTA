import json
import sqlite3
from datetime import UTC, datetime

from pydantic import ValidationError

from core.models import AnalysisResult, ProviderStatus, RiskCategory
from database.connection import Database, DatabaseError
from database.models import ScanRecord, ScanStatus, ScanTargetType


class ScanRepository:
    def __init__(self, database: Database) -> None:
        self._database = database

    def initialize(self) -> None:
        self._database.initialize()

    @staticmethod
    def status_for_analysis(analysis: AnalysisResult) -> ScanStatus:
        statuses = [
            provider.provider_status for provider in analysis.provider_results
        ]
        successful = sum(
            status == ProviderStatus.SUCCESS for status in statuses
        )
        if statuses and successful == len(statuses):
            return ScanStatus.COMPLETED
        if successful:
            return ScanStatus.PARTIAL
        return ScanStatus.FAILED

    def save_scan(
        self,
        telegram_user_id: int,
        analysis: AnalysisResult,
        *,
        scan_status: ScanStatus | None = None,
    ) -> ScanRecord:
        self._validate_user_id(telegram_user_id)
        return self._insert_scan(
            analysis,
            telegram_user_id=telegram_user_id,
            api_identity=None,
            scan_status=scan_status,
        )

    def save_api_scan(
        self,
        api_identity: str,
        analysis: AnalysisResult,
        *,
        scan_status: ScanStatus | None = None,
    ) -> ScanRecord:
        cleaned = self._validate_api_identity(api_identity)
        return self._insert_scan(
            analysis,
            telegram_user_id=None,
            api_identity=cleaned,
            scan_status=scan_status,
        )

    def _insert_scan(
        self,
        analysis: AnalysisResult,
        *,
        telegram_user_id: int | None,
        api_identity: str | None,
        scan_status: ScanStatus | None = None,
    ) -> ScanRecord:
        created_at = analysis.scan_time
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)
        created_at = created_at.astimezone(UTC)
        provider_json = json.dumps(
            [
                provider.model_dump(mode="json")
                for provider in analysis.provider_results
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        resolved_status = scan_status or self.status_for_analysis(analysis)
        record = ScanRecord(
            id=analysis.scan_id,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
            target=analysis.target,
            target_type=analysis.target_type.upper(),
            risk_score=analysis.assessment.risk_score,
            risk_category=analysis.assessment.category,
            confidence=analysis.assessment.confidence,
            provider_results=analysis.provider_results,
            scan_status=resolved_status,
            created_at=created_at,
        )

        with self._database.connection() as connection, connection:
            connection.execute(
                """
                INSERT INTO scans (
                    id, telegram_user_id, api_identity, target, target_type,
                    risk_score, risk_category, confidence, provider_results,
                    scan_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    record.telegram_user_id,
                    record.api_identity,
                    record.target,
                    record.target_type,
                    record.risk_score,
                    record.risk_category.value,
                    record.confidence.value if record.confidence else None,
                    provider_json,
                    record.scan_status.value,
                    record.created_at.isoformat(),
                ),
            )
        return record

    def get_scan_by_id(
        self, scan_id: str, telegram_user_id: int
    ) -> ScanRecord | None:
        self._validate_user_id(telegram_user_id)
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT id, telegram_user_id, api_identity, target, target_type,
                       risk_score, risk_category, confidence, provider_results,
                       scan_status, created_at
                FROM scans
                WHERE id = ? AND telegram_user_id = ?
                """,
                (scan_id, telegram_user_id),
            ).fetchone()
        return self._record_from_row(row) if row is not None else None

    def get_api_scan_by_id(
        self, scan_id: str, api_identity: str
    ) -> ScanRecord | None:
        cleaned = self._validate_api_identity(api_identity)
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT id, telegram_user_id, api_identity, target, target_type,
                       risk_score, risk_category, confidence, provider_results,
                       scan_status, created_at
                FROM scans
                WHERE id = ? AND api_identity = ?
                """,
                (scan_id, cleaned),
            ).fetchone()
        return self._record_from_row(row) if row is not None else None

    def get_user_scan_history(
        self,
        telegram_user_id: int,
        *,
        limit: int = 10,
        offset: int = 0,
    ) -> list[ScanRecord]:
        self._validate_user_id(telegram_user_id)
        self._validate_pagination(limit, offset)

        with self._database.connection() as connection:
            rows = connection.execute(
                """
                SELECT id, telegram_user_id, api_identity, target, target_type,
                       risk_score, risk_category, confidence, provider_results,
                       scan_status, created_at
                FROM scans
                WHERE telegram_user_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (telegram_user_id, limit, offset),
            ).fetchall()
        return [self._record_from_row(row) for row in rows]

    def get_api_scan_history(
        self,
        api_identity: str,
        *,
        limit: int = 10,
        offset: int = 0,
    ) -> list[ScanRecord]:
        cleaned = self._validate_api_identity(api_identity)
        self._validate_pagination(limit, offset)

        with self._database.connection() as connection:
            rows = connection.execute(
                """
                SELECT id, telegram_user_id, api_identity, target, target_type,
                       risk_score, risk_category, confidence, provider_results,
                       scan_status, created_at
                FROM scans
                WHERE api_identity = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (cleaned, limit, offset),
            ).fetchall()
        return [self._record_from_row(row) for row in rows]

    def get_user_scan_count(self, telegram_user_id: int) -> int:
        self._validate_user_id(telegram_user_id)
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS scan_count
                FROM scans
                WHERE telegram_user_id = ?
                """,
                (telegram_user_id,),
            ).fetchone()
        return int(row["scan_count"])

    def get_api_scan_count(self, api_identity: str) -> int:
        cleaned = self._validate_api_identity(api_identity)
        with self._database.connection() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS scan_count
                FROM scans
                WHERE api_identity = ?
                """,
                (cleaned,),
            ).fetchone()
        return int(row["scan_count"])

    def get_user_scans_in_range(
        self,
        telegram_user_id: int,
        *,
        start_at: datetime | None = None,
        end_at: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[ScanRecord], int]:
        self._validate_user_id(telegram_user_id)
        return self._query_scans_in_range(
            "telegram_user_id",
            telegram_user_id,
            start_at=start_at,
            end_at=end_at,
            limit=limit,
            offset=offset,
        )

    def get_api_scans_in_range(
        self,
        api_identity: str,
        *,
        start_at: datetime | None = None,
        end_at: datetime | None = None,
        search: str | None = None,
        risk_category: RiskCategory | None = None,
        target_type: ScanTargetType | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[ScanRecord], int]:
        cleaned = self._validate_api_identity(api_identity)
        return self._query_scans_in_range(
            "api_identity",
            cleaned,
            start_at=start_at,
            end_at=end_at,
            search=search,
            risk_category=risk_category,
            target_type=target_type,
            limit=limit,
            offset=offset,
        )

    def _query_scans_in_range(
        self,
        owner_column: str,
        owner_value: int | str,
        *,
        start_at: datetime | None,
        end_at: datetime | None,
        search: str | None = None,
        risk_category: RiskCategory | None = None,
        target_type: ScanTargetType | None = None,
        limit: int,
        offset: int,
    ) -> tuple[list[ScanRecord], int]:
        if owner_column not in {"telegram_user_id", "api_identity"}:
            raise ValueError("Unsupported scan owner filter.")
        if limit < 1 or limit > 1000 or offset < 0:
            raise ValueError("History pagination values are invalid.")

        clauses = [f"{owner_column} = ?"]
        params: list[object] = [owner_value]

        if risk_category is not None:
            clauses.append("risk_category = ?")
            params.append(risk_category.value)

        if target_type is not None:
            clauses.append("target_type = ?")
            params.append(target_type)

        if search is not None and search.strip():
            escaped = (
                search.strip()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            pattern = f"%{escaped}%"
            clauses.append(
                "(LOWER(target) LIKE LOWER(?) ESCAPE '\\' OR LOWER(id) LIKE LOWER(?) ESCAPE '\\')"
            )
            params.extend([pattern, pattern])

        if start_at is not None:
            norm_start = (
                start_at.replace(tzinfo=UTC)
                if start_at.tzinfo is None
                else start_at.astimezone(UTC)
            )
            clauses.append(self._database.sql_ts_cmp("created_at", ">="))
            params.append(norm_start.isoformat())

        if end_at is not None:
            norm_end = (
                end_at.replace(tzinfo=UTC)
                if end_at.tzinfo is None
                else end_at.astimezone(UTC)
            )
            clauses.append(self._database.sql_ts_cmp("created_at", "<="))
            params.append(norm_end.isoformat())

        if start_at is not None and end_at is not None:
            norm_start = (
                start_at.replace(tzinfo=UTC)
                if start_at.tzinfo is None
                else start_at.astimezone(UTC)
            )
            norm_end = (
                end_at.replace(tzinfo=UTC)
                if end_at.tzinfo is None
                else end_at.astimezone(UTC)
            )
            if norm_start > norm_end:
                raise ValueError("start_at must not be after end_at.")

        where_sql = " AND ".join(clauses)
        with self._database.connection() as connection:
            count_row = connection.execute(
                f"SELECT COUNT(*) AS scan_count FROM scans WHERE {where_sql}",
                tuple(params),
            ).fetchone()
            total = int(count_row["scan_count"])
            rows = connection.execute(
                f"""
                SELECT id, telegram_user_id, api_identity, target, target_type,
                       risk_score, risk_category, confidence, provider_results,
                       scan_status, created_at
                FROM scans
                WHERE {where_sql}
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        return [self._record_from_row(row) for row in rows], total

    def get_api_dashboard_aggregates(
        self,
        api_identity: str,
        *,
        window_start: datetime,
        window_end: datetime,
        recent_limit: int = 10,
    ) -> tuple[dict[str, int], int, list[tuple[str, str, int]], list[ScanRecord]]:
        """Aggregate risk counts, daily trends, and recent scans in one SQL pass."""
        cleaned = self._validate_api_identity(api_identity)
        if recent_limit < 1 or recent_limit > 100:
            raise ValueError("recent_limit must be between 1 and 100.")
        norm_start = (
            window_start.replace(tzinfo=UTC)
            if window_start.tzinfo is None
            else window_start.astimezone(UTC)
        )
        norm_end = (
            window_end.replace(tzinfo=UTC)
            if window_end.tzinfo is None
            else window_end.astimezone(UTC)
        )

        with self._database.connection() as connection:
            dist_rows = connection.execute(
                """
                SELECT risk_category, COUNT(*) AS cnt
                FROM scans
                WHERE api_identity = ?
                GROUP BY risk_category
                """,
                (cleaned,),
            ).fetchall()
            day_expr = self._database.sql_utc_date("created_at")
            ts_ge = self._database.sql_ts_cmp("created_at", ">=")
            ts_le = self._database.sql_ts_cmp("created_at", "<=")
            trend_rows = connection.execute(
                f"""
                SELECT {day_expr} AS day_key, risk_category, COUNT(*) AS cnt
                FROM scans
                WHERE api_identity = ?
                  AND {ts_ge}
                  AND {ts_le}
                GROUP BY day_key, risk_category
                """,
                (cleaned, norm_start.isoformat(), norm_end.isoformat()),
            ).fetchall()
            recent_rows = connection.execute(
                """
                SELECT id, telegram_user_id, api_identity, target, target_type,
                       risk_score, risk_category, confidence, provider_results,
                       scan_status, created_at
                FROM scans
                WHERE api_identity = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (cleaned, recent_limit),
            ).fetchall()

        distribution: dict[str, int] = {cat.value: 0 for cat in RiskCategory}
        total_scans = 0
        for row in dist_rows:
            cat_val = str(row["risk_category"])
            cnt = int(row["cnt"])
            distribution[cat_val] = distribution.get(cat_val, 0) + cnt
            total_scans += cnt

        trend_points = [
            (str(row["day_key"]), str(row["risk_category"]), int(row["cnt"]))
            for row in trend_rows
        ]
        recent_records = [self._record_from_row(row) for row in recent_rows]
        return distribution, total_scans, trend_points, recent_records

    def delete_user_scan(
        self, scan_id: str, telegram_user_id: int
    ) -> bool:
        self._validate_user_id(telegram_user_id)
        with self._database.connection() as connection, connection:
            cursor = connection.execute(
                "DELETE FROM scans WHERE id = ? AND telegram_user_id = ?",
                (scan_id, telegram_user_id),
            )
        return cursor.rowcount == 1

    def clear_user_scan_history(self, telegram_user_id: int) -> int:
        self._validate_user_id(telegram_user_id)
        with self._database.connection() as connection, connection:
            cursor = connection.execute(
                "DELETE FROM scans WHERE telegram_user_id = ?",
                (telegram_user_id,),
            )
        return cursor.rowcount

    @staticmethod
    def _validate_user_id(telegram_user_id: int) -> None:
        if telegram_user_id <= 0:
            raise ValueError("Telegram user ID must be positive.")

    @staticmethod
    def _validate_api_identity(api_identity: str) -> str:
        if not isinstance(api_identity, str) or not api_identity.strip():
            raise ValueError("API identity must be a non-empty string.")
        cleaned = api_identity.strip()
        if len(cleaned) > 128:
            raise ValueError("API identity must be at most 128 characters.")
        return cleaned

    @staticmethod
    def _validate_pagination(limit: int, offset: int) -> None:
        if not 1 <= limit <= 100 or offset < 0:
            raise ValueError("History pagination values are invalid.")

    @staticmethod
    def _record_from_row(row: sqlite3.Row) -> ScanRecord:
        try:
            provider_results = json.loads(row["provider_results"])
            if not isinstance(provider_results, list):
                raise TypeError("Stored provider results must be a list.")
            return ScanRecord(
                id=row["id"],
                telegram_user_id=row["telegram_user_id"],
                api_identity=row["api_identity"],
                target=row["target"],
                target_type=row["target_type"],
                risk_score=row["risk_score"],
                risk_category=row["risk_category"],
                confidence=row["confidence"],
                provider_results=provider_results,
                scan_status=row["scan_status"],
                created_at=datetime.fromisoformat(row["created_at"]),
            )
        except (json.JSONDecodeError, TypeError, ValueError, ValidationError) as exc:
            raise DatabaseError("A stored scan record is invalid.") from exc
