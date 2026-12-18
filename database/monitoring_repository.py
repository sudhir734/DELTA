from __future__ import annotations

import json
import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

logger = logging.getLogger(__name__)

from core.monitoring.hunter import default_builtin_hunting_rules
from core.monitoring.models import (
    AlertDeliveryRecord,
    AlertSeverity,
    AlertStatus,
    AssetBaseline,
    AssetChange,
    AssetImportance,
    AssetObservation,
    AssetRunStatus,
    BaselineSnapshot,
    HuntRunResult,
    MonitoredAsset,
    MonitoringAlert,
    MonitoringDashboardSummary,
    MonitoringExecution,
    MonitoringJob,
    MonitoringProfile,
    MonitoringStatus,
    OwnershipStatus,
    ThreatDetection,
    ThreatHuntingRule,
)
from core.monitoring.profiles import default_builtin_profiles
from core.unified_intel.entities import sanitize_payload_dict, sanitize_text_for_secrets
from database.connection import Database


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    dt = datetime.fromisoformat(raw)
    return _utc(dt)


def _safe_json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


class DuplicateMonitoringJobError(RuntimeError):
    """Raised when an active PENDING or RUNNING job already exists for (asset, profile)."""


class DuplicateMonitoredAssetError(RuntimeError):
    """Raised when an identical normalized asset is already registered for the tenant."""


class MonitoringRepository:
    """Tenant-isolated SQLite repository for M14 continuous monitoring & threat hunting."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def seed_builtins(self, *, now: datetime | None = None) -> None:
        ts = _utc(now or datetime.now(UTC))
        profiles = default_builtin_profiles(now=ts)
        rules = default_builtin_hunting_rules(now=ts)
        with self._database.connection() as conn, conn:
            for p in profiles:
                conn.execute(
                    """
                    INSERT INTO monitoring_profiles (
                        profile_id, tenant_scope, name, tier, modules_json,
                        interval_hours, max_duration_seconds, max_provider_requests,
                        sensitivity, alert_threshold, max_retries, is_builtin,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    (
                        p.profile_id,
                        "global",
                        p.name,
                        p.tier,
                        json.dumps(p.modules),
                        p.interval_hours,
                        p.max_duration_seconds,
                        p.max_provider_requests,
                        p.sensitivity,
                        p.alert_threshold,
                        p.max_retries,
                        p.created_at.isoformat(),
                        p.updated_at.isoformat(),
                    ),
                )
            for r in rules:
                conn.execute(
                    """
                    INSERT INTO threat_hunting_rules (
                        rule_id, tenant_scope, name, description, category,
                        severity, enabled, rule_version, min_confidence,
                        conditions_json, data_sources_json, recommended_action,
                        is_builtin, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    (
                        r.rule_id,
                        "global",
                        r.name,
                        r.description,
                        r.category,
                        r.severity,
                        1 if r.enabled else 0,
                        r.rule_version,
                        r.min_confidence,
                        json.dumps(r.conditions),
                        json.dumps(r.data_sources),
                        r.recommended_action,
                        r.created_at.isoformat(),
                        r.updated_at.isoformat(),
                    ),
                )

    # ------------------------------------------------------------------
    # Monitoring Profiles
    # ------------------------------------------------------------------
    def list_profiles(self, *, tenant_scope: str) -> list[MonitoringProfile]:
        self.seed_builtins()
        with self._database.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM monitoring_profiles
                WHERE tenant_scope IN ('global', ?)
                ORDER BY is_builtin DESC, interval_hours DESC, name ASC
                """,
                (tenant_scope,),
            ).fetchall()
        return [self._row_to_profile(r) for r in rows]

    def get_profile(
        self, profile_id: str, *, tenant_scope: str
    ) -> MonitoringProfile | None:
        self.seed_builtins()
        with self._database.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM monitoring_profiles
                WHERE profile_id = ? AND tenant_scope IN ('global', ?)
                """,
                (profile_id, tenant_scope),
            ).fetchone()
        return self._row_to_profile(row) if row is not None else None

    def save_profile(self, profile: MonitoringProfile) -> MonitoringProfile:
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO monitoring_profiles (
                    profile_id, tenant_scope, name, tier, modules_json,
                    interval_hours, max_duration_seconds, max_provider_requests,
                    sensitivity, alert_threshold, max_retries, is_builtin,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    profile.profile_id,
                    profile.tenant_scope,
                    sanitize_text_for_secrets(profile.name)[:128],
                    profile.tier,
                    json.dumps(profile.modules),
                    profile.interval_hours,
                    profile.max_duration_seconds,
                    profile.max_provider_requests,
                    profile.sensitivity,
                    profile.alert_threshold,
                    profile.max_retries,
                    1 if profile.is_builtin else 0,
                    profile.created_at.isoformat(),
                    profile.updated_at.isoformat(),
                ),
            )
        return profile

    @staticmethod
    def _row_to_profile(row: sqlite3.Row) -> MonitoringProfile:
        return MonitoringProfile(
            profile_id=row["profile_id"],
            tenant_scope=row["tenant_scope"],
            name=row["name"],
            tier=row["tier"],
            modules=_safe_json_loads(row["modules_json"], ["m8_domain_ip"]),
            interval_hours=row["interval_hours"],
            max_duration_seconds=row["max_duration_seconds"],
            max_provider_requests=row["max_provider_requests"],
            sensitivity=row["sensitivity"],
            alert_threshold=row["alert_threshold"],
            max_retries=row["max_retries"],
            is_builtin=bool(row["is_builtin"]),
            created_at=_parse_dt(row["created_at"]) or datetime.now(UTC),
            updated_at=_parse_dt(row["updated_at"]) or datetime.now(UTC),
        )

    # ------------------------------------------------------------------
    # Monitored Assets CRUD
    # ------------------------------------------------------------------
    def count_tenant_assets(self, *, tenant_scope: str) -> int:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM monitored_assets WHERE tenant_scope = ?",
                (tenant_scope,),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def create_asset(
        self,
        *,
        asset: MonitoredAsset,
        telegram_user_id: int | None,
        api_identity: str | None,
    ) -> MonitoredAsset:
        clean_desc = sanitize_text_for_secrets(asset.description)[:1000]
        clean_disp = sanitize_text_for_secrets(asset.display_name)[:512]
        clean_ev = sanitize_text_for_secrets(asset.ownership_evidence)[:500]
        try:
            with self._database.connection() as conn, conn:
                conn.execute(
                    """
                    INSERT INTO monitored_assets (
                        id, tenant_scope, telegram_user_id, api_identity, owner_label,
                        asset_type, normalized_identifier, display_name, description,
                        importance, monitoring_status, ownership_status, ownership_evidence,
                        profile_id, interval_hours, next_run_at, last_attempted_at,
                        last_succeeded_at, last_status, last_risk_category,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        asset.asset_id,
                        asset.tenant_scope,
                        telegram_user_id,
                        api_identity,
                        asset.owner_label[:128],
                        asset.asset_type,
                        asset.normalized_identifier,
                        clean_disp,
                        clean_desc,
                        asset.importance,
                        asset.monitoring_status,
                        asset.ownership_status,
                        clean_ev,
                        asset.profile_id,
                        asset.interval_hours,
                        asset.next_run_at.isoformat() if asset.next_run_at else None,
                        asset.last_attempted_at.isoformat() if asset.last_attempted_at else None,
                        asset.last_succeeded_at.isoformat() if asset.last_succeeded_at else None,
                        asset.last_status,
                        asset.last_risk_category,
                        asset.created_at.isoformat(),
                        asset.updated_at.isoformat(),
                    ),
                )
        except Exception as exc:
            # Map sqlite UNIQUE violation cleanly
            cause = exc.__cause__
            if isinstance(cause, sqlite3.IntegrityError):
                raise DuplicateMonitoredAssetError(
                    "An asset with this normalized identifier and type is already registered."
                ) from exc
            raise
        return asset.model_copy(
            update={"description": clean_desc, "display_name": clean_disp, "ownership_evidence": clean_ev}
        )

    def get_asset(
        self, asset_id: str, *, tenant_scope: str
    ) -> MonitoredAsset | None:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT * FROM monitored_assets WHERE id = ? AND tenant_scope = ?",
                (asset_id, tenant_scope),
            ).fetchone()
        return self._row_to_asset(row) if row is not None else None

    def find_asset_by_identifier(
        self,
        *,
        tenant_scope: str,
        asset_type: str,
        normalized_identifier: str,
    ) -> MonitoredAsset | None:
        with self._database.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM monitored_assets
                WHERE tenant_scope = ? AND asset_type = ? AND normalized_identifier = ?
                """,
                (tenant_scope, asset_type, normalized_identifier),
            ).fetchone()
        return self._row_to_asset(row) if row is not None else None

    def list_assets(
        self,
        *,
        tenant_scope: str,
        search: str | None = None,
        asset_type: str | None = None,
        status: MonitoringStatus | None = None,
        importance: AssetImportance | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[MonitoredAsset], int]:
        clauses = ["tenant_scope = ?"]
        params: list[Any] = [tenant_scope]
        if search:
            clauses.append("(LOWER(normalized_identifier) LIKE ? OR LOWER(display_name) LIKE ?)")
            like = f"%{search.strip().lower()}%"
            params.extend([like, like])
        if asset_type:
            clauses.append("asset_type = ?")
            params.append(asset_type)
        if status:
            clauses.append("monitoring_status = ?")
            params.append(status)
        if importance:
            clauses.append("importance = ?")
            params.append(importance)
        where = " AND ".join(clauses)
        with self._database.connection() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM monitored_assets WHERE {where}",
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT * FROM monitored_assets WHERE {where}
                ORDER BY updated_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        total = int(total_row["cnt"]) if total_row else 0
        return [self._row_to_asset(r) for r in rows], total

    def update_asset(
        self,
        *,
        asset_id: str,
        tenant_scope: str,
        display_name: str | None = None,
        description: str | None = None,
        importance: AssetImportance | None = None,
        monitoring_status: MonitoringStatus | None = None,
        ownership_status: OwnershipStatus | None = None,
        ownership_evidence: str | None = None,
        profile_id: str | None = None,
        interval_hours: int | None = None,
        next_run_at: datetime | None = None,
        updated_at: datetime | None = None,
    ) -> MonitoredAsset | None:
        now = _utc(updated_at or datetime.now(UTC))
        sets = ["updated_at = ?"]
        params: list[Any] = [now.isoformat()]
        if display_name is not None:
            sets.append("display_name = ?")
            params.append(sanitize_text_for_secrets(display_name)[:512])
        if description is not None:
            sets.append("description = ?")
            params.append(sanitize_text_for_secrets(description)[:1000])
        if importance is not None:
            sets.append("importance = ?")
            params.append(importance)
        if monitoring_status is not None:
            sets.append("monitoring_status = ?")
            params.append(monitoring_status)
        if ownership_status is not None:
            sets.append("ownership_status = ?")
            params.append(ownership_status)
        if ownership_evidence is not None:
            sets.append("ownership_evidence = ?")
            params.append(sanitize_text_for_secrets(ownership_evidence)[:500])
        if profile_id is not None:
            sets.append("profile_id = ?")
            params.append(profile_id)
        if interval_hours is not None:
            sets.append("interval_hours = ?")
            params.append(interval_hours)
        if next_run_at is not None:
            sets.append("next_run_at = ?")
            params.append(_utc(next_run_at).isoformat())
        params.extend([asset_id, tenant_scope])
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                f"UPDATE monitored_assets SET {', '.join(sets)} WHERE id = ? AND tenant_scope = ?",
                tuple(params),
            )
            if cur.rowcount == 0:
                return None
        return self.get_asset(asset_id, tenant_scope=tenant_scope)

    def record_asset_run_outcome(
        self,
        *,
        asset_id: str,
        tenant_scope: str,
        last_status: AssetRunStatus,
        last_risk_category: str | None = None,
        attempted_at: datetime,
        succeeded_at: datetime | None,
        next_run_at: datetime | None,
    ) -> None:
        sets = ["last_attempted_at = ?", "last_status = ?", "updated_at = ?"]
        params: list[Any] = [_utc(attempted_at).isoformat(), last_status, _utc(attempted_at).isoformat()]
        if succeeded_at is not None:
            sets.append("last_succeeded_at = ?")
            params.append(_utc(succeeded_at).isoformat())
        if next_run_at is not None:
            sets.append("next_run_at = ?")
            params.append(_utc(next_run_at).isoformat())
        if last_risk_category is not None:
            sets.append("last_risk_category = ?")
            params.append(last_risk_category[:32])
        params.extend([asset_id, tenant_scope])
        with self._database.connection() as conn, conn:
            conn.execute(
                f"UPDATE monitored_assets SET {', '.join(sets)} WHERE id = ? AND tenant_scope = ?",
                tuple(params),
            )

    def delete_asset(self, asset_id: str, *, tenant_scope: str) -> bool:
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                "DELETE FROM monitored_assets WHERE id = ? AND tenant_scope = ?",
                (asset_id, tenant_scope),
            )
        return cur.rowcount > 0

    def list_due_assets(
        self,
        *,
        now: datetime,
        tenant_scope: str | None = None,
        limit: int = 50,
    ) -> list[MonitoredAsset]:
        now_iso = _utc(now).isoformat()
        with self._database.connection() as conn:
            if tenant_scope is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM monitored_assets
                    WHERE tenant_scope = ?
                      AND monitoring_status = 'active'
                      AND (next_run_at IS NULL OR next_run_at <= ?)
                    ORDER BY COALESCE(next_run_at, '') ASC
                    LIMIT ?
                    """,
                    (tenant_scope, now_iso, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM monitored_assets
                    WHERE monitoring_status = 'active'
                      AND (next_run_at IS NULL OR next_run_at <= ?)
                    ORDER BY COALESCE(next_run_at, '') ASC
                    LIMIT ?
                    """,
                    (now_iso, limit),
                ).fetchall()
        return [self._row_to_asset(r) for r in rows]

    @staticmethod
    def _row_to_asset(row: sqlite3.Row) -> MonitoredAsset:
        return MonitoredAsset(
            asset_id=row["id"],
            tenant_scope=row["tenant_scope"],
            owner_label=row["owner_label"],
            asset_type=row["asset_type"],
            normalized_identifier=row["normalized_identifier"],
            display_name=row["display_name"],
            description=row["description"],
            importance=row["importance"],
            monitoring_status=row["monitoring_status"],
            ownership_status=row["ownership_status"],
            ownership_evidence=row["ownership_evidence"],
            profile_id=row["profile_id"],
            interval_hours=row["interval_hours"],
            next_run_at=_parse_dt(row["next_run_at"]),
            last_attempted_at=_parse_dt(row["last_attempted_at"]),
            last_succeeded_at=_parse_dt(row["last_succeeded_at"]),
            last_status=row["last_status"],
            last_risk_category=row["last_risk_category"],
            created_at=_parse_dt(row["created_at"]) or datetime.now(UTC),
            updated_at=_parse_dt(row["updated_at"]) or datetime.now(UTC),
        )

    # ------------------------------------------------------------------
    # Persistent Jobs, Locking, Leases & Executions
    # ------------------------------------------------------------------
    def count_active_jobs(self, *, tenant_scope: str) -> int:
        with self._database.connection() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM monitoring_jobs
                WHERE tenant_scope = ? AND status IN ('PENDING', 'RUNNING')
                """,
                (tenant_scope,),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def create_job(
        self,
        job: MonitoringJob,
        *,
        allow_duplicate: bool = False,
    ) -> MonitoringJob:
        try:
            with self._database.connection() as conn, conn:
                if not allow_duplicate:
                    dup = conn.execute(
                        """
                        SELECT job_id FROM monitoring_jobs
                        WHERE asset_id = ? AND profile_id = ? AND status IN ('PENDING', 'RUNNING')
                        """,
                        (job.asset_id, job.profile_id),
                    ).fetchone()
                    if dup is not None:
                        raise DuplicateMonitoringJobError(
                            "An active monitoring job already exists for this asset and profile."
                        )
                conn.execute(
                    """
                    INSERT INTO monitoring_jobs (
                        job_id, tenant_scope, asset_id, profile_id, trigger_type,
                        status, lock_token, worker_id, lease_expires_at,
                        attempt_count, max_retries, scheduled_for, started_at,
                        completed_at, error_message, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        job.job_id,
                        job.tenant_scope,
                        job.asset_id,
                        job.profile_id,
                        job.trigger_type,
                        job.status,
                        job.lock_token,
                        job.worker_id,
                        job.lease_expires_at.isoformat() if job.lease_expires_at else None,
                        job.attempt_count,
                        job.max_retries,
                        job.scheduled_for.isoformat(),
                        job.started_at.isoformat() if job.started_at else None,
                        job.completed_at.isoformat() if job.completed_at else None,
                        job.error_message,
                        job.created_at.isoformat(),
                    ),
                )
        except Exception as exc:
            if isinstance(exc.__cause__, sqlite3.IntegrityError):
                raise DuplicateMonitoringJobError(
                    "An active monitoring job already exists for this asset and profile."
                ) from exc
            raise
        return job

    def acquire_job_lease(
        self,
        *,
        job_id: str,
        worker_id: str,
        lease_seconds: int,
        now: datetime | None = None,
    ) -> MonitoringJob | None:
        ts = _utc(now or datetime.now(UTC))
        lock_token = f"lck-{uuid4().hex}"
        lease_until = ts + timedelta(seconds=max(30, lease_seconds))
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                """
                UPDATE monitoring_jobs
                SET status = 'RUNNING',
                    lock_token = ?,
                    worker_id = ?,
                    lease_expires_at = ?,
                    started_at = COALESCE(started_at, ?),
                    attempt_count = attempt_count + 1
                WHERE job_id = ?
                  AND (
                      status = 'PENDING'
                      OR (status = 'RUNNING' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
                  )
                """,
                (lock_token, worker_id[:64], lease_until.isoformat(), ts.isoformat(), job_id, ts.isoformat()),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM monitoring_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        return self._row_to_job(row) if row is not None else None

    def complete_job(
        self,
        *,
        job_id: str,
        lock_token: str | None,
        status: str,
        error_message: str | None = None,
        completed_at: datetime | None = None,
    ) -> MonitoringJob | None:
        ts = _utc(completed_at or datetime.now(UTC))
        clean_err = sanitize_text_for_secrets(error_message)[:500] if error_message else None
        with self._database.connection() as conn, conn:
            if lock_token:
                cur = conn.execute(
                    """
                    UPDATE monitoring_jobs
                    SET status = ?, completed_at = ?, error_message = ?, lock_token = NULL, lease_expires_at = NULL
                    WHERE job_id = ? AND lock_token = ? AND status != 'CANCELLED'
                    """,
                    (status, ts.isoformat(), clean_err, job_id, lock_token),
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE monitoring_jobs
                    SET status = ?, completed_at = ?, error_message = ?, lock_token = NULL, lease_expires_at = NULL
                    WHERE job_id = ? AND status != 'CANCELLED'
                    """,
                    (status, ts.isoformat(), clean_err, job_id),
                )
            row = conn.execute("SELECT * FROM monitoring_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if cur.rowcount == 0 and row is None:
                return None
        return self._row_to_job(row) if row is not None else None

    def cancel_job(
        self,
        job_id: str,
        *,
        tenant_scope: str,
        now: datetime | None = None,
    ) -> MonitoringJob | None:
        ts = _utc(now or datetime.now(UTC))
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                """
                UPDATE monitoring_jobs
                SET status = 'CANCELLED',
                    completed_at = ?,
                    lock_token = NULL,
                    lease_expires_at = NULL,
                    error_message = 'Cancelled by user request.'
                WHERE job_id = ? AND tenant_scope = ? AND status IN ('PENDING', 'RUNNING')
                """,
                (ts.isoformat(), job_id, tenant_scope),
            )
            row = conn.execute(
                "SELECT * FROM monitoring_jobs WHERE job_id = ? AND tenant_scope = ?",
                (job_id, tenant_scope),
            ).fetchone()
            if cur.rowcount == 0 and row is None:
                return None
        return self._row_to_job(row) if row is not None else None

    def recover_stale_jobs(
        self,
        *,
        now: datetime | None = None,
        tenant_scope: str | None = None,
    ) -> list[MonitoringJob]:
        """Requeue or fail abandoned RUNNING jobs whose worker leases have expired."""
        ts = _utc(now or datetime.now(UTC))
        ts_iso = ts.isoformat()
        recovered: list[MonitoringJob] = []
        with self._database.connection() as conn, conn:
            if tenant_scope is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM monitoring_jobs
                    WHERE tenant_scope = ?
                      AND status = 'RUNNING'
                      AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
                    """,
                    (tenant_scope, ts_iso),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM monitoring_jobs
                    WHERE status = 'RUNNING'
                      AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
                    """,
                    (ts_iso,),
                ).fetchall()

            for row in rows:
                job = self._row_to_job(row)
                if job.attempt_count <= job.max_retries:
                    conn.execute(
                        """
                        UPDATE monitoring_jobs
                        SET status = 'PENDING',
                            trigger_type = 'recovery',
                            lock_token = NULL,
                            worker_id = NULL,
                            lease_expires_at = NULL,
                            error_message = 'Recovered after stale worker lease expiration.'
                        WHERE job_id = ?
                        """,
                        (job.job_id,),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE monitoring_jobs
                        SET status = 'FAILED',
                            completed_at = ?,
                            lock_token = NULL,
                            lease_expires_at = NULL,
                            error_message = 'Exhausted max retries after worker lease timeout.'
                        WHERE job_id = ?
                        """,
                        (ts_iso, job.job_id),
                    )
                updated_row = conn.execute(
                    "SELECT * FROM monitoring_jobs WHERE job_id = ?",
                    (job.job_id,),
                ).fetchone()
                if updated_row is not None:
                    recovered.append(self._row_to_job(updated_row))
        return recovered

    def get_job(self, job_id: str, *, tenant_scope: str) -> MonitoringJob | None:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT * FROM monitoring_jobs WHERE job_id = ? AND tenant_scope = ?",
                (job_id, tenant_scope),
            ).fetchone()
        return self._row_to_job(row) if row is not None else None

    def list_jobs(
        self,
        *,
        tenant_scope: str,
        asset_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[MonitoringJob], int]:
        clauses = ["tenant_scope = ?"]
        params: list[Any] = [tenant_scope]
        if asset_id:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = " AND ".join(clauses)
        with self._database.connection() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM monitoring_jobs WHERE {where}",
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT * FROM monitoring_jobs WHERE {where}
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        total = int(total_row["cnt"]) if total_row else 0
        return [self._row_to_job(r) for r in rows], total

    @staticmethod
    def _row_to_job(row: sqlite3.Row) -> MonitoringJob:
        return MonitoringJob(
            job_id=row["job_id"],
            tenant_scope=row["tenant_scope"],
            asset_id=row["asset_id"],
            profile_id=row["profile_id"],
            trigger_type=row["trigger_type"],
            status=row["status"],
            lock_token=row["lock_token"],
            worker_id=row["worker_id"],
            lease_expires_at=_parse_dt(row["lease_expires_at"]),
            attempt_count=row["attempt_count"],
            max_retries=row["max_retries"],
            scheduled_for=_parse_dt(row["scheduled_for"]) or datetime.now(UTC),
            started_at=_parse_dt(row["started_at"]),
            completed_at=_parse_dt(row["completed_at"]),
            error_message=row["error_message"],
            created_at=_parse_dt(row["created_at"]) or datetime.now(UTC),
        )

    def save_execution(self, exe: MonitoringExecution) -> MonitoringExecution:
        clean_errs = [sanitize_text_for_secrets(e)[:300] for e in exe.errors]
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO monitoring_executions (
                    execution_id, job_id, tenant_scope, asset_id, status,
                    duration_ms, provider_requests_used, changes_detected,
                    detections_triggered, alerts_created, provider_statuses_json,
                    errors_json, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    exe.execution_id,
                    exe.job_id,
                    exe.tenant_scope,
                    exe.asset_id,
                    exe.status,
                    exe.duration_ms,
                    exe.provider_requests_used,
                    exe.changes_detected,
                    exe.detections_triggered,
                    exe.alerts_created,
                    json.dumps(exe.provider_statuses),
                    json.dumps(clean_errs),
                    exe.started_at.isoformat(),
                    exe.completed_at.isoformat(),
                ),
            )
        return exe.model_copy(update={"errors": clean_errs})

    def list_executions(
        self,
        *,
        tenant_scope: str,
        asset_id: str | None = None,
        limit: int = 30,
        offset: int = 0,
    ) -> tuple[list[MonitoringExecution], int]:
        clauses = ["tenant_scope = ?"]
        params: list[Any] = [tenant_scope]
        if asset_id:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        where = " AND ".join(clauses)
        with self._database.connection() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM monitoring_executions WHERE {where}",
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT * FROM monitoring_executions WHERE {where}
                ORDER BY completed_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        total = int(total_row["cnt"]) if total_row else 0
        return [self._row_to_execution(r) for r in rows], total

    @staticmethod
    def _row_to_execution(row: sqlite3.Row) -> MonitoringExecution:
        return MonitoringExecution(
            execution_id=row["execution_id"],
            job_id=row["job_id"],
            tenant_scope=row["tenant_scope"],
            asset_id=row["asset_id"],
            status=row["status"],
            duration_ms=row["duration_ms"],
            provider_requests_used=row["provider_requests_used"],
            changes_detected=row["changes_detected"],
            detections_triggered=row["detections_triggered"],
            alerts_created=row["alerts_created"],
            provider_statuses=_safe_json_loads(row["provider_statuses_json"], {}),
            errors=_safe_json_loads(row["errors_json"], []),
            started_at=_parse_dt(row["started_at"]) or datetime.now(UTC),
            completed_at=_parse_dt(row["completed_at"]) or datetime.now(UTC),
        )

    # ------------------------------------------------------------------
    # Baselines, Observations & Changes
    # ------------------------------------------------------------------
    def save_baseline_version(self, baseline: AssetBaseline) -> AssetBaseline:
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                UPDATE monitoring_baselines SET is_current = 0
                WHERE asset_id = ? AND tenant_scope = ?
                """,
                (baseline.asset_id, baseline.tenant_scope),
            )
            conn.execute(
                """
                INSERT INTO monitoring_baselines (
                    baseline_id, tenant_scope, asset_id, version, snapshot_hash,
                    snapshot_json, source_refs_json, is_current, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    baseline.baseline_id,
                    baseline.tenant_scope,
                    baseline.asset_id,
                    baseline.version,
                    baseline.snapshot_hash,
                    baseline.snapshot.model_dump_json(),
                    json.dumps(baseline.source_refs),
                    baseline.created_at.isoformat(),
                ),
            )
        return baseline

    def get_current_baseline(
        self, asset_id: str, *, tenant_scope: str
    ) -> AssetBaseline | None:
        with self._database.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM monitoring_baselines
                WHERE asset_id = ? AND tenant_scope = ?
                ORDER BY version DESC LIMIT 1
                """,
                (asset_id, tenant_scope),
            ).fetchone()
        return self._row_to_baseline(row) if row is not None else None

    def list_baselines(
        self, asset_id: str, *, tenant_scope: str, limit: int = 20
    ) -> list[AssetBaseline]:
        with self._database.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM monitoring_baselines
                WHERE asset_id = ? AND tenant_scope = ?
                ORDER BY version DESC LIMIT ?
                """,
                (asset_id, tenant_scope, limit),
            ).fetchall()
        return [self._row_to_baseline(r) for r in rows]

    @staticmethod
    def _row_to_baseline(row: sqlite3.Row) -> AssetBaseline:
        snap = BaselineSnapshot.model_validate(
            _safe_json_loads(row["snapshot_json"], {})
        )
        return AssetBaseline(
            baseline_id=row["baseline_id"],
            tenant_scope=row["tenant_scope"],
            asset_id=row["asset_id"],
            version=row["version"],
            snapshot_hash=row["snapshot_hash"],
            snapshot=snap,
            source_refs=_safe_json_loads(row["source_refs_json"], {}),
            is_current=bool(row["is_current"]),
            created_at=_parse_dt(row["created_at"]) or datetime.now(UTC),
        )

    def save_observations(self, observations: list[AssetObservation]) -> None:
        if not observations:
            return
        with self._database.connection() as conn, conn:
            conn.executemany(
                """
                INSERT INTO asset_observations (
                    observation_id, tenant_scope, asset_id, execution_id,
                    source_subsystem, source_record_ref, observation_type,
                    confidence, payload_json, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        o.observation_id,
                        o.tenant_scope,
                        o.asset_id,
                        o.execution_id,
                        o.source_subsystem,
                        o.source_record_ref,
                        o.observation_type,
                        o.confidence,
                        json.dumps(sanitize_payload_dict(o.payload)),
                        o.observed_at.isoformat(),
                    )
                    for o in observations
                ],
            )

    def save_changes(self, changes: list[AssetChange]) -> None:
        if not changes:
            return
        with self._database.connection() as conn, conn:
            conn.executemany(
                """
                INSERT INTO asset_changes (
                    change_id, tenant_scope, asset_id, execution_id,
                    baseline_from_version, baseline_to_version, change_type,
                    source_subsystem, evidence_ref, previous_summary, new_summary,
                    confidence, severity, change_status, first_observed_at, detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        c.change_id,
                        c.tenant_scope,
                        c.asset_id,
                        c.execution_id,
                        c.baseline_from_version,
                        c.baseline_to_version,
                        c.change_type,
                        c.source_subsystem,
                        c.evidence_ref,
                        sanitize_text_for_secrets(c.previous_summary)[:500],
                        sanitize_text_for_secrets(c.new_summary)[:500],
                        c.confidence,
                        c.severity,
                        c.change_status,
                        c.first_observed_at.isoformat(),
                        c.detected_at.isoformat(),
                    )
                    for c in changes
                ],
            )

    def list_changes(
        self,
        *,
        tenant_scope: str,
        asset_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AssetChange], int]:
        clauses = ["tenant_scope = ?"]
        params: list[Any] = [tenant_scope]
        if asset_id:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        where = " AND ".join(clauses)
        with self._database.connection() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM asset_changes WHERE {where}",
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT * FROM asset_changes WHERE {where}
                ORDER BY detected_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        total = int(total_row["cnt"]) if total_row else 0
        return [self._row_to_change(r) for r in rows], total

    @staticmethod
    def _row_to_change(row: sqlite3.Row) -> AssetChange:
        return AssetChange(
            change_id=row["change_id"],
            tenant_scope=row["tenant_scope"],
            asset_id=row["asset_id"],
            execution_id=row["execution_id"],
            baseline_from_version=row["baseline_from_version"],
            baseline_to_version=row["baseline_to_version"],
            change_type=row["change_type"],
            source_subsystem=row["source_subsystem"],
            evidence_ref=row["evidence_ref"],
            previous_summary=row["previous_summary"],
            new_summary=row["new_summary"],
            confidence=row["confidence"],
            severity=row["severity"],
            change_status=row["change_status"],
            first_observed_at=_parse_dt(row["first_observed_at"]) or datetime.now(UTC),
            detected_at=_parse_dt(row["detected_at"]) or datetime.now(UTC),
        )

    # ------------------------------------------------------------------
    # Threat Hunting Rules, Detections & Hunt Runs
    # ------------------------------------------------------------------
    def list_hunting_rules(self, *, tenant_scope: str) -> list[ThreatHuntingRule]:
        self.seed_builtins()
        with self._database.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM threat_hunting_rules
                WHERE tenant_scope IN ('global', ?)
                ORDER BY is_builtin DESC, rule_id ASC
                """,
                (tenant_scope,),
            ).fetchall()
        return [self._row_to_rule(r) for r in rows]

    def get_hunting_rule(
        self, rule_id: str, *, tenant_scope: str
    ) -> ThreatHuntingRule | None:
        self.seed_builtins()
        with self._database.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM threat_hunting_rules
                WHERE rule_id = ? AND tenant_scope IN ('global', ?)
                """,
                (rule_id, tenant_scope),
            ).fetchone()
        return self._row_to_rule(row) if row is not None else None

    def save_hunting_rule(self, rule: ThreatHuntingRule) -> ThreatHuntingRule:
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO threat_hunting_rules (
                    rule_id, tenant_scope, name, description, category,
                    severity, enabled, rule_version, min_confidence,
                    conditions_json, data_sources_json, recommended_action,
                    is_builtin, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule.rule_id,
                    rule.tenant_scope,
                    sanitize_text_for_secrets(rule.name)[:160],
                    sanitize_text_for_secrets(rule.description)[:1000],
                    rule.category,
                    rule.severity,
                    1 if rule.enabled else 0,
                    rule.rule_version,
                    rule.min_confidence,
                    json.dumps(rule.conditions),
                    json.dumps(rule.data_sources),
                    sanitize_text_for_secrets(rule.recommended_action)[:500],
                    1 if rule.is_builtin else 0,
                    rule.created_at.isoformat(),
                    rule.updated_at.isoformat(),
                ),
            )
        return rule

    def update_hunting_rule(
        self,
        *,
        rule_id: str,
        tenant_scope: str,
        enabled: bool | None = None,
        severity: AlertSeverity | None = None,
        conditions: dict[str, Any] | None = None,
        recommended_action: str | None = None,
        updated_at: datetime | None = None,
    ) -> ThreatHuntingRule | None:
        now = _utc(updated_at or datetime.now(UTC))
        # Built-in rules live under 'global'; tenant may only mutate its own custom rules
        sets = ["updated_at = ?", "rule_version = rule_version + 1"]
        params: list[Any] = [now.isoformat()]
        if enabled is not None:
            sets.append("enabled = ?")
            params.append(1 if enabled else 0)
        if severity is not None:
            sets.append("severity = ?")
            params.append(severity)
        if conditions is not None:
            sets.append("conditions_json = ?")
            params.append(json.dumps(conditions))
        if recommended_action is not None:
            sets.append("recommended_action = ?")
            params.append(sanitize_text_for_secrets(recommended_action)[:500])
        params.extend([rule_id, tenant_scope])
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                f"""
                UPDATE threat_hunting_rules
                SET {', '.join(sets)}
                WHERE rule_id = ? AND tenant_scope = ?
                """,
                tuple(params),
            )
            if cur.rowcount == 0:
                return None
        return self.get_hunting_rule(rule_id, tenant_scope=tenant_scope)

    @staticmethod
    def _row_to_rule(row: sqlite3.Row) -> ThreatHuntingRule:
        return ThreatHuntingRule(
            rule_id=row["rule_id"],
            tenant_scope=row["tenant_scope"],
            name=row["name"],
            description=row["description"],
            category=row["category"],
            severity=row["severity"],
            enabled=bool(row["enabled"]),
            rule_version=row["rule_version"],
            min_confidence=row["min_confidence"],
            conditions=_safe_json_loads(row["conditions_json"], {}),
            data_sources=_safe_json_loads(row["data_sources_json"], []),
            recommended_action=row["recommended_action"],
            is_builtin=bool(row["is_builtin"]),
            created_at=_parse_dt(row["created_at"]) or datetime.now(UTC),
            updated_at=_parse_dt(row["updated_at"]) or datetime.now(UTC),
        )

    def save_detections(self, detections: list[ThreatDetection]) -> None:
        if not detections:
            return
        with self._database.connection() as conn, conn:
            conn.executemany(
                """
                INSERT INTO threat_detections (
                    detection_id, tenant_scope, asset_id, execution_id, hunt_id,
                    detection_kind, rule_id, title, category, severity, confidence,
                    explanation, evidence_json, recommended_action, dedup_key, detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        d.detection_id,
                        d.tenant_scope,
                        d.asset_id,
                        d.execution_id,
                        d.hunt_id,
                        d.detection_kind,
                        d.rule_id,
                        sanitize_text_for_secrets(d.title)[:256],
                        d.category,
                        d.severity,
                        d.confidence,
                        sanitize_text_for_secrets(d.explanation)[:1000],
                        json.dumps(sanitize_payload_dict(d.evidence)),
                        sanitize_text_for_secrets(d.recommended_action)[:500],
                        d.dedup_key,
                        d.detected_at.isoformat(),
                    )
                    for d in detections
                ],
            )

    def list_detections(
        self,
        *,
        tenant_scope: str,
        asset_id: str | None = None,
        severity: AlertSeverity | None = None,
        detection_kind: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ThreatDetection], int]:
        clauses = ["tenant_scope = ?"]
        params: list[Any] = [tenant_scope]
        if asset_id:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if detection_kind:
            clauses.append("detection_kind = ?")
            params.append(detection_kind)
        where = " AND ".join(clauses)
        with self._database.connection() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM threat_detections WHERE {where}",
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT * FROM threat_detections WHERE {where}
                ORDER BY detected_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        total = int(total_row["cnt"]) if total_row else 0
        return [self._row_to_detection(r) for r in rows], total

    @staticmethod
    def _row_to_detection(row: sqlite3.Row) -> ThreatDetection:
        return ThreatDetection(
            detection_id=row["detection_id"],
            tenant_scope=row["tenant_scope"],
            asset_id=row["asset_id"],
            execution_id=row["execution_id"],
            hunt_id=row["hunt_id"],
            detection_kind=row["detection_kind"],
            rule_id=row["rule_id"],
            title=row["title"],
            category=row["category"],
            severity=row["severity"],
            confidence=row["confidence"],
            explanation=row["explanation"],
            evidence=_safe_json_loads(row["evidence_json"], []),
            recommended_action=row["recommended_action"],
            dedup_key=row["dedup_key"],
            detected_at=_parse_dt(row["detected_at"]) or datetime.now(UTC),
        )

    # ------------------------------------------------------------------
    # Alerts & Delivery History
    # ------------------------------------------------------------------
    def get_active_alert_by_dedup_key(
        self, dedup_key: str, *, tenant_scope: str
    ) -> MonitoringAlert | None:
        with self._database.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM monitoring_alerts
                WHERE tenant_scope = ? AND dedup_key = ?
                  AND status IN ('OPEN', 'ACKNOWLEDGED', 'ESCALATED')
                ORDER BY updated_at DESC LIMIT 1
                """,
                (tenant_scope, dedup_key),
            ).fetchone()
        return self._row_to_alert(row) if row is not None else None

    def upsert_alert(self, alert: MonitoringAlert) -> MonitoringAlert:
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO monitoring_alerts (
                    alert_id, tenant_scope, asset_id, detection_id, dedup_key,
                    severity, priority_score, status, title, description,
                    evidence_refs_json, recommended_action, occurrence_count,
                    cooldown_until, delivery_status, investigation_id,
                    acknowledged_by, acknowledged_at, resolved_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    detection_id = excluded.detection_id,
                    severity = excluded.severity,
                    priority_score = excluded.priority_score,
                    status = excluded.status,
                    description = excluded.description,
                    evidence_refs_json = excluded.evidence_refs_json,
                    occurrence_count = excluded.occurrence_count,
                    cooldown_until = excluded.cooldown_until,
                    delivery_status = excluded.delivery_status,
                    investigation_id = excluded.investigation_id,
                    updated_at = excluded.updated_at
                """,
                (
                    alert.alert_id,
                    alert.tenant_scope,
                    alert.asset_id,
                    alert.detection_id,
                    alert.dedup_key,
                    alert.severity,
                    alert.priority_score,
                    alert.status,
                    sanitize_text_for_secrets(alert.title)[:256],
                    sanitize_text_for_secrets(alert.description)[:1000],
                    json.dumps(alert.evidence_refs),
                    sanitize_text_for_secrets(alert.recommended_action)[:500],
                    alert.occurrence_count,
                    alert.cooldown_until.isoformat() if alert.cooldown_until else None,
                    alert.delivery_status,
                    alert.investigation_id,
                    alert.acknowledged_by,
                    alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
                    alert.resolved_at.isoformat() if alert.resolved_at else None,
                    alert.created_at.isoformat(),
                    alert.updated_at.isoformat(),
                ),
            )
        return alert

    def get_alert(self, alert_id: str, *, tenant_scope: str) -> MonitoringAlert | None:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT * FROM monitoring_alerts WHERE alert_id = ? AND tenant_scope = ?",
                (alert_id, tenant_scope),
            ).fetchone()
        return self._row_to_alert(row) if row is not None else None

    def list_alerts(
        self,
        *,
        tenant_scope: str,
        asset_id: str | None = None,
        status: AlertStatus | None = None,
        severity: AlertSeverity | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[MonitoringAlert], int]:
        clauses = ["tenant_scope = ?"]
        params: list[Any] = [tenant_scope]
        if asset_id:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        where = " AND ".join(clauses)
        with self._database.connection() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM monitoring_alerts WHERE {where}",
                tuple(params),
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT * FROM monitoring_alerts WHERE {where}
                ORDER BY priority_score DESC, updated_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        total = int(total_row["cnt"]) if total_row else 0
        return [self._row_to_alert(r) for r in rows], total

    def update_alert_status(
        self,
        *,
        alert_id: str,
        tenant_scope: str,
        new_status: AlertStatus,
        actor_label: str | None = None,
        investigation_id: str | None = None,
        now: datetime | None = None,
    ) -> MonitoringAlert | None:
        ts = _utc(now or datetime.now(UTC))
        ts_iso = ts.isoformat()
        sets = ["status = ?", "updated_at = ?"]
        params: list[Any] = [new_status, ts_iso]
        if new_status == "ACKNOWLEDGED":
            sets.extend(["acknowledged_by = ?", "acknowledged_at = ?"])
            params.extend([actor_label or tenant_scope, ts_iso])
        elif new_status == "RESOLVED":
            sets.append("resolved_at = ?")
            params.append(ts_iso)
        if investigation_id is not None:
            sets.append("investigation_id = ?")
            params.append(investigation_id)
        params.extend([alert_id, tenant_scope])
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                f"UPDATE monitoring_alerts SET {', '.join(sets)} WHERE alert_id = ? AND tenant_scope = ?",
                tuple(params),
            )
            if cur.rowcount == 0:
                return None
        return self.get_alert(alert_id, tenant_scope=tenant_scope)

    def add_alert_delivery(self, record: AlertDeliveryRecord) -> None:
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO alert_delivery_history (
                    delivery_id, alert_id, tenant_scope, channel, status, detail, delivered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.delivery_id,
                    record.alert_id,
                    record.tenant_scope,
                    record.channel,
                    record.status,
                    sanitize_text_for_secrets(record.detail)[:500],
                    record.delivered_at.isoformat(),
                ),
            )
            if record.channel in {"telegram", "n8n"} and record.status in {"delivered", "suppressed", "failed"}:
                conn.execute(
                    """
                    UPDATE monitoring_alerts SET delivery_status = ?
                    WHERE alert_id = ? AND tenant_scope = ?
                    """,
                    (record.status, record.alert_id, record.tenant_scope),
                )

    def list_alert_deliveries(
        self, alert_id: str, *, tenant_scope: str
    ) -> list[AlertDeliveryRecord]:
        with self._database.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM alert_delivery_history
                WHERE alert_id = ? AND tenant_scope = ?
                ORDER BY delivered_at DESC LIMIT 20
                """,
                (alert_id, tenant_scope),
            ).fetchall()
        return [
            AlertDeliveryRecord(
                delivery_id=r["delivery_id"],
                alert_id=r["alert_id"],
                tenant_scope=r["tenant_scope"],
                channel=r["channel"],
                status=r["status"],
                detail=r["detail"],
                delivered_at=_parse_dt(r["delivered_at"]) or datetime.now(UTC),
            )
            for r in rows
        ]

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> MonitoringAlert:
        return MonitoringAlert(
            alert_id=row["alert_id"],
            tenant_scope=row["tenant_scope"],
            asset_id=row["asset_id"],
            detection_id=row["detection_id"],
            dedup_key=row["dedup_key"],
            severity=row["severity"],
            priority_score=row["priority_score"],
            status=row["status"],
            title=row["title"],
            description=row["description"],
            evidence_refs=_safe_json_loads(row["evidence_refs_json"], []),
            recommended_action=row["recommended_action"],
            occurrence_count=row["occurrence_count"],
            cooldown_until=_parse_dt(row["cooldown_until"]),
            delivery_status=row["delivery_status"],
            investigation_id=row["investigation_id"],
            acknowledged_by=row["acknowledged_by"],
            acknowledged_at=_parse_dt(row["acknowledged_at"]),
            resolved_at=_parse_dt(row["resolved_at"]),
            created_at=_parse_dt(row["created_at"]) or datetime.now(UTC),
            updated_at=_parse_dt(row["updated_at"]) or datetime.now(UTC),
        )

    # ------------------------------------------------------------------
    # Persistent Monitoring State, Hunt Runs & Retention Cleanup
    # ------------------------------------------------------------------
    def save_hunt_result(self, result: HuntRunResult) -> HuntRunResult:
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO monitoring_state (state_key, tenant_scope, state_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(state_key) DO UPDATE SET
                    state_json = excluded.state_json,
                    updated_at = excluded.updated_at
                """,
                (
                    f"hunt:{result.hunt_id}",
                    result.tenant_scope,
                    result.model_dump_json(),
                    result.executed_at.isoformat(),
                ),
            )
        return result

    def get_hunt_result(
        self, hunt_id: str, *, tenant_scope: str
    ) -> HuntRunResult | None:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT state_json FROM monitoring_state WHERE state_key = ? AND tenant_scope = ?",
                (f"hunt:{hunt_id}", tenant_scope),
            ).fetchone()
        if row is None:
            return None
        return HuntRunResult.model_validate(_safe_json_loads(row["state_json"], {}))

    def list_recent_hunts(
        self, *, tenant_scope: str, limit: int = 10
    ) -> list[HuntRunResult]:
        with self._database.connection() as conn:
            rows = conn.execute(
                """
                SELECT state_json FROM monitoring_state
                WHERE tenant_scope = ? AND state_key LIKE 'hunt:%'
                ORDER BY updated_at DESC LIMIT ?
                """,
                (tenant_scope, limit),
            ).fetchall()
        out: list[HuntRunResult] = []
        for r in rows:
            try:
                out.append(HuntRunResult.model_validate(_safe_json_loads(r["state_json"], {})))
            except Exception as exc:  # noqa: BLE001
                logger.warning("Skipped malformed hunt state record (%s).", type(exc).__name__)
        return out

    def try_acquire_scheduler_lock(
        self, *, owner_id: str, ttl_seconds: int = 30, now: datetime | None = None
    ) -> bool:
        """Acquire or renew persistent scheduler lease in monitoring_state."""
        ts = _utc(now or datetime.now(UTC))
        lease_until = (ts + timedelta(seconds=max(5, ttl_seconds))).isoformat()
        payload = json.dumps({"owner_id": owner_id, "lease_until": lease_until})
        with self._database.connection() as conn, conn:
            row = conn.execute(
                "SELECT state_json FROM monitoring_state WHERE state_key = 'scheduler:global_lock'"
            ).fetchone()
            if row is not None:
                cur_state = _safe_json_loads(row["state_json"], {})
                cur_owner = cur_state.get("owner_id")
                cur_exp = _parse_dt(cur_state.get("lease_until"))
                if cur_owner != owner_id and cur_exp is not None and ts < cur_exp:
                    return False
            conn.execute(
                """
                INSERT INTO monitoring_state (state_key, tenant_scope, state_json, updated_at)
                VALUES ('scheduler:global_lock', 'global', ?, ?)
                ON CONFLICT(state_key) DO UPDATE SET
                    state_json = excluded.state_json,
                    updated_at = excluded.updated_at
                """,
                (payload, ts.isoformat()),
            )
        return True

    def prune_old_records(
        self, *, retention_days: int, now: datetime | None = None
    ) -> int:
        cutoff = (_utc(now or datetime.now(UTC)) - timedelta(days=max(1, retention_days))).isoformat()
        deleted = 0
        with self._database.connection() as conn, conn:
            for table, col in (
                ("monitoring_jobs", "created_at"),
                ("monitoring_executions", "completed_at"),
                ("asset_observations", "observed_at"),
                ("asset_changes", "detected_at"),
                ("threat_detections", "detected_at"),
            ):
                if table == "monitoring_jobs":
                    cur = conn.execute(
                        f"DELETE FROM {table} WHERE {col} < ? AND status IN ('COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')",
                        (cutoff,),
                    )
                else:
                    cur = conn.execute(f"DELETE FROM {table} WHERE {col} < ?", (cutoff,))
                deleted += cur.rowcount
        return deleted

    def get_dashboard_summary(self, *, tenant_scope: str) -> MonitoringDashboardSummary:
        self.seed_builtins()
        with self._database.connection() as conn:
            asset_counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_a,
                    SUM(CASE WHEN monitoring_status = 'active' THEN 1 ELSE 0 END) AS active_a,
                    SUM(CASE WHEN monitoring_status IN ('disabled', 'paused') THEN 1 ELSE 0 END) AS disabled_a
                FROM monitored_assets WHERE tenant_scope = ?
                """,
                (tenant_scope,),
            ).fetchone()
            job_counts = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status IN ('PENDING', 'RUNNING') THEN 1 ELSE 0 END) AS running_j,
                    SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_j
                FROM monitoring_jobs WHERE tenant_scope = ?
                """,
                (tenant_scope,),
            ).fetchone()
            alert_counts = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status IN ('OPEN', 'ESCALATED', 'ACKNOWLEDGED') THEN 1 ELSE 0 END) AS open_a,
                    SUM(CASE WHEN status IN ('OPEN', 'ESCALATED') AND severity = 'CRITICAL' THEN 1 ELSE 0 END) AS crit_a,
                    SUM(CASE WHEN status IN ('OPEN', 'ESCALATED') AND severity = 'HIGH' THEN 1 ELSE 0 END) AS high_a
                FROM monitoring_alerts WHERE tenant_scope = ?
                """,
                (tenant_scope,),
            ).fetchone()
            det_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM threat_detections WHERE tenant_scope = ?",
                (tenant_scope,),
            ).fetchone()
            rule_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM threat_hunting_rules
                WHERE tenant_scope IN ('global', ?) AND enabled = 1
                """,
                (tenant_scope,),
            ).fetchone()
            chg_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM asset_changes WHERE tenant_scope = ?",
                (tenant_scope,),
            ).fetchone()
            sev_rows = conn.execute(
                """
                SELECT severity, COUNT(*) AS cnt FROM monitoring_alerts
                WHERE tenant_scope = ? GROUP BY severity
                """,
                (tenant_scope,),
            ).fetchall()
            mon_day_expr = self._database.sql_utc_date("detected_at")
            trend_rows = conn.execute(
                f"""
                SELECT {mon_day_expr} AS day, COUNT(*) AS changes
                FROM asset_changes WHERE tenant_scope = ?
                GROUP BY day ORDER BY day DESC LIMIT 14
                """,
                (tenant_scope,),
            ).fetchall()

        recent_changes, _ = self.list_changes(tenant_scope=tenant_scope, limit=10)
        recent_alerts, _ = self.list_alerts(tenant_scope=tenant_scope, limit=10)
        recent_execs, _ = self.list_executions(tenant_scope=tenant_scope, limit=10)

        total_assets = int(asset_counts["total_a"] or 0) if asset_counts else 0
        failed_jobs = int(job_counts["failed_j"] or 0) if job_counts else 0
        health = "idle" if total_assets == 0 else ("degraded" if failed_jobs > 0 else "healthy")
        sev_breakdown = {r["severity"]: int(r["cnt"]) for r in sev_rows}
        trend = [{"date": r["day"], "changes": int(r["changes"])} for r in reversed(trend_rows)]

        return MonitoringDashboardSummary(
            total_assets=total_assets,
            active_assets=int(asset_counts["active_a"] or 0) if asset_counts else 0,
            disabled_assets=int(asset_counts["disabled_a"] or 0) if asset_counts else 0,
            running_jobs=int(job_counts["running_j"] or 0) if job_counts else 0,
            failed_jobs=failed_jobs,
            total_changes_recent=int(chg_row["cnt"] or 0) if chg_row else 0,
            open_alerts=int(alert_counts["open_a"] or 0) if alert_counts else 0,
            critical_alerts=int(alert_counts["crit_a"] or 0) if alert_counts else 0,
            high_alerts=int(alert_counts["high_a"] or 0) if alert_counts else 0,
            total_detections=int(det_row["cnt"] or 0) if det_row else 0,
            active_rules=int(rule_row["cnt"] or 0) if rule_row else 0,
            monitoring_health=health,
            recent_changes=recent_changes,
            recent_alerts=recent_alerts,
            recent_executions=recent_execs,
            change_trend=trend,
            alert_severity_breakdown=sev_breakdown,
        )
